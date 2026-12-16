import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import os from 'node:os';
import { stat } from 'node:fs/promises';
import { readState, readPidFile, readHandshake } from './state.mjs';
import { probeDaemon } from './control.mjs';
import { probeLiveness } from './liveness.mjs';
import { clearPacRouting } from './pac.mjs';
import { acquireRuntime } from './runtime.mjs';
import { recordRuntimeEvent } from './runtime-identity.mjs';
import { writeShutdownIntent } from './shutdown-intent.mjs';
import { logLine, errorFields } from './log-line.mjs';
import { STATE_DIR } from './config.mjs';

const exec = promisify(execFile);
const alive = (pid) => {
  try { process.kill(pid, 0); return true; }
  catch (error) { if (error.code === 'ESRCH') return false; if (error.code === 'EPERM') return true; throw error; }
};
const coreCount = () => os.cpus().length;
export const healthTimeoutPolicy = ({ decision, failingForMs, unhealthyMs, unreachableForMs, unreachableMs }) => {
  if (decision === 'hung') return true;
  if (decision === 'unreachable') return unreachableForMs >= unreachableMs;
  if (decision === 'slow') return false;
  return failingForMs >= unhealthyMs;
};
const hasLivenessFile = async (directory) => {
  try { await stat(path.join(directory, 'liveness.json')); return true; }
  catch (error) { if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return false; throw error; }
};

// Three outcomes distinguish an exited process from a live, unrelated owner.
export async function verifyOwnedDaemon(pid, { readPid = readPidFile, state = readState, run = exec,
  loadavg = os.loadavg, cores = coreCount,
} = {}) {
  const current = await state();
  if (await readPid() !== pid || current?.pid !== pid || current.runtime_role !== 'daemon') return 'unverified';
  const expected = current.runtime_entry;
  if (typeof expected !== 'string' || !expected.startsWith(path.join(STATE_DIR, 'runtime', 'build-')) || !expected.endsWith('/src/server.mjs')) return 'unverified';
  const timeout = Math.min(10000, Math.ceil(2000 * Math.max(1, loadavg()[0] / Math.max(1, cores()))));
  let stdout;
  try { ({ stdout } = await run('/bin/ps', ['-p', String(pid), '-o', 'args='], { timeout, maxBuffer: 16384 })); }
  catch (error) {
    if (error.killed || error.signal) {
      throw Object.assign(new Error(error.message, { cause: error }), { code: 'GUARDIAN_VERIFY_TIMEOUT', signal: error.signal, killed: error.killed });
    }
    if (error.code === 1) return 'gone';
    throw error;
  }
  if (!stdout.trim()) return 'gone';
  return /(?:^|\s)\S*node(?:\s|$)/.test(stdout) && stdout.includes(`${expected} --daemon`) ? 'owned' : 'unverified';
}

// Single-shot helper: escalation belongs to createGuardian's state across ticks.
export async function terminateOwnedDaemon(pid, { signal = process.kill.bind(process), ...deps } = {}) {
  if (await verifyOwnedDaemon(pid, deps) !== 'owned') return false;
  try { await signal(pid, 'SIGTERM'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  return true;
}

export function createGuardian({ read = readState, readPid = readPidFile, handshake = readHandshake,
  probe = probeDaemon, liveness = probeLiveness, livenessExists = hasLivenessFile, directory = STATE_DIR,
  isAlive = alive, acquire = acquireRuntime, restore = clearPacRouting,
  run = exec, signal = process.kill.bind(process), intent = writeShutdownIntent,
  record = recordRuntimeEvent, log = logLine, now = Date.now, loadavg = os.loadavg, cores = coreCount,
  unhealthyMs = 30000, killAfterMs = 25000, shouldTerminate = healthTimeoutPolicy, sleepGapMs = Infinity,
} = {}) {
  let failingPid = null, failureSince = null, termination = null, lastTickEnd = null;
  let unreachableSince = null, livenessSeen = false, previousFlows = null, lastSlowAt = null;
  const lastFailureEvent = new Map();
  const resetFailure = () => {
    failingPid = null; failureSince = null; unreachableSince = null;
    livenessSeen = false; previousFlows = null;
  };
  const reportFailure = async (step, error, started) => {
    const details = { step, ...errorFields(error), elapsed_ms: now() - started, load1: loadavg()[0] };
    log('guardian', 'step failed', details);
    if (!lastFailureEvent.has(step) || now() - lastFailureEvent.get(step) >= 60000) {
      lastFailureEvent.set(step, now());
      try { await record('guardian_step_failed', { source: 'guardian', details }); }
      catch (recordError) {
        // Do not recursively try to journal a journal failure.
        log('guardian', 'step failed', { step: 'record', ...errorFields(recordError), elapsed_ms: now() - started, load1: details.load1 });
      }
    }
  };
  const step = async (name, fn) => {
    const started = now();
    try { return await fn(); }
    catch (error) { await reportFailure(name, error, started); throw Object.assign(new Error(`Guardian step failed: ${name}`, { cause: error }), { guardianStep: name }); }
  };
  const event = (name, pid, details) => step('record', () => record(name, { source: 'guardian', pid, reason: 'health_timeout', details }));
  const verify = (pid) => step('verify', () => verifyOwnedDaemon(pid, { readPid, state: read, run, loadavg, cores }));
  const send = (pid, sig) => step('signal', async () => {
    try { await signal(pid, sig); return true; }
    catch (error) { if (error.code === 'ESRCH') return false; throw error; }
  });
  const exited = async () => {
    termination.gone = true;
    await event('restarted_unresponsive_owner', termination.pid, { exit_wait_ms: now() - termination.requestedAt });
    termination = null; resetFailure();
    return { action: 'owner_exited' };
  };
  return async () => {
    // A gap far beyond the tick interval means the Mac slept. Nothing was
    // probed meanwhile, so restart the failure windows instead of counting it.
    if (lastTickEnd !== null && now() - lastTickEnd > sleepGapMs) {
      resetFailure();
      // The owner had no awake time to exit: restart the SIGTERM grace.
      if (termination && !termination.killed && !termination.gone) termination.sigtermAt = now();
    }
    try {
      // Finish pending termination even if shutdown cleared state or a new owner started.
      if (termination) {
        if (termination.killEventPending) {
          await event('killed_unresponsive_owner', termination.pid, { exit_wait_ms: now() - termination.requestedAt });
          termination.killEventPending = false;
        }
        if (termination.gone || !await step('is_alive', () => isAlive(termination.pid))) return await exited();
        if (now() - termination.sigtermAt < killAfterMs) return { action: 'waiting_for_exit' };
        const ownership = await verify(termination.pid);
        if (ownership === 'gone') return await exited();
        if (ownership !== 'owned') {
          termination = null; resetFailure();
          return { action: 'unverified_owner_preserved' };
        }
        if (termination.killed) return { action: 'waiting_for_exit' };
        if (!await send(termination.pid, 'SIGKILL')) { termination.gone = true; return await exited(); }
        termination.killed = true; termination.killEventPending = true;
        await event('killed_unresponsive_owner', termination.pid, { exit_wait_ms: now() - termination.requestedAt });
        termination.killEventPending = false;
        return { action: 'kill_requested' };
      }
      const state = await step('read', read);
      if (!state?.pid || state.runtime_role !== 'daemon') { resetFailure(); return { action: 'idle' }; }
      if (!await step('is_alive', () => isAlive(state.pid))) {
        let release;
        const acquired = await step('acquire', async () => {
          try { release = await acquire({ wait: false }); return true; }
          catch (error) { if (error.code === 'RUNTIME_BUSY') return false; throw error; }
        });
        if (!acquired) return { action: 'waiting_for_owner' };
        try {
          const current = await step('read', read);
          if (current?.pid !== state.pid || await step('is_alive', () => isAlive(state.pid))) return { action: 'owner_changed' };
          if (current.routing_active) {
            await step('suspend', async () => {
              const { recordRoutingSuspension } = await import('./pac.mjs');
              await recordRoutingSuspension({ state: current, reason: 'guardian_recovery', record, now, phase: 'pending' });
            });
            await step('restore', () => restore({ recoverStale: true, verifyRestore: true }));
            await step('suspend_complete', async () => {
              const { recordRoutingSuspension } = await import('./pac.mjs');
              await recordRoutingSuspension({ state: current, reason: 'guardian_recovery', record, now });
            });
            await step('record', () => record('restored_dead_owner_routing', { source: 'guardian', pid: state.pid }));
          }
          resetFailure(); return { action: 'dead_owner_recovered' };
        } finally { await step('release', release); }
      }
      if (await step('read_pid', readPid) !== state.pid) { resetFailure(); return { action: 'startup_in_progress' }; }
      const load1 = loadavg()[0], coreTotal = Math.max(1, cores());
      const lf = Math.max(1, load1 / coreTotal);
      const probeTimeoutMs = Math.min(5000, 1000 * lf);
      const unreachableMs = Math.min(120000, 30000 * lf);
      const hangCeilingMs = Math.min(180000, 60000 * lf);
      const auth = await step('handshake', handshake);
      if (auth && await step('probe', () => probe(auth.controlUrl, auth.token, probeTimeoutMs, { client_id: 'guardian-probe' }))) {
        resetFailure(); return { action: 'healthy' };
      }
      if (failingPid !== state.pid) { resetFailure(); failingPid = state.pid; failureSince = now(); }
      const failingForMs = now() - failureSince;
      const answer = await step('liveness', () => liveness({ directory, timeoutMs: Math.min(3000, 750 * lf) }));
      // A stale discovery file must not let another process vouch for this owner.
      const live = answer?.pid === state.pid && Number.isFinite(answer.heartbeat_age_ms) ? answer : null;
      let decision, flowsDelta = 0;
      if (live) {
        livenessSeen = true;
        const flows = live.progress?.flows_completed;
        if (Number.isFinite(flows)) {
          flowsDelta = previousFlows === null ? 0 : Math.max(0, flows - previousFlows);
          previousFlows = flows;
        }
        // Any answer breaks continuous unreachability, including renewed progress.
        unreachableSince = null;
        decision = live.heartbeat_age_ms >= hangCeilingMs ? 'hung' : 'slow';
        if (decision === 'slow' && (lastSlowAt === null || now() - lastSlowAt >= 60000)) {
          lastSlowAt = now();
          const details = { probe_failing_for_ms: failingForMs, heartbeat_age_ms: live.heartbeat_age_ms,
            verdict: live.verdict ?? null, lag_p99_ms: live.lag_p99_ms ?? null, elu: live.elu ?? null,
            load1, cores: coreTotal, flows_completed: flows ?? null, flows_delta: flowsDelta };
          log('guardian', 'slow owner kept', details);
          await event('slow_owner_observed', state.pid, details);
        }
      } else {
        livenessSeen = await step('liveness_file', () => livenessExists(directory)) || livenessSeen;
        if (livenessSeen) {
          unreachableSince ??= now();
          decision = 'unreachable';
        } else decision = 'legacy_timeout';
      }
      const unreachableForMs = unreachableSince === null ? 0 : now() - unreachableSince;
      if (!await step('decision', () => shouldTerminate({ failingForMs, unhealthyMs: Math.min(120000, unhealthyMs * lf),
        state, decision, liveness: live, flowsDelta, unreachableForMs, unreachableMs, hangCeilingMs, load1, cores: coreTotal }))) {
        return { action: 'waiting_for_health' };
      }
      const ownership = await verify(state.pid);
      if (ownership === 'unverified') return { action: 'unverified_owner_preserved' };
      if (ownership === 'gone') {
        termination = { pid: state.pid, sigtermAt: now(), requestedAt: now(), gone: true };
        return await exited();
      }
      await step('intent', () => intent({ targetPid: state.pid, reason: 'guardian_health_timeout', by: 'guardian' }));
      await event('terminating_unresponsive_owner', state.pid, { failing_for_ms: failingForMs, decision,
        heartbeat_age_ms: live?.heartbeat_age_ms ?? null, unreachable_for_ms: unreachableForMs,
        load1, cores: coreTotal, hang_ceiling_ms: hangCeilingMs, probe_timeout_ms: probeTimeoutMs });
      const sent = await send(state.pid, 'SIGTERM');
      termination = { pid: state.pid, sigtermAt: now(), requestedAt: now(), gone: !sent };
      if (!sent) return await exited();
      return { action: 'restart_requested' };
    } catch (error) {
      if (error?.guardianStep) return { action: 'step_failed', step: error.guardianStep };
      await reportFailure('tick', error, now());
      return { action: 'step_failed', step: 'tick' };
    } finally { lastTickEnd = now(); }
  };
}
