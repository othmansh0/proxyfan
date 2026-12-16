import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as pac from '../src/lib/pac.mjs';
import { createRoutingClaimsStore } from '../src/lib/routing-claims.mjs';
import { STATE_DIR, patchState, readState, clearState } from '../src/lib/state.mjs';
import { reconcileRuntime } from '../src/lib/runtime.mjs';
import { createGuardian } from '../src/lib/guardian.mjs';

async function fixture(t, options = {}) {
  // Only ever reset a temporary state directory, never a real installation.
  const real = ['.proxy-mcp', '.proxyfan'].map((name) => path.join(os.homedir(), name));
  assert.ok(!real.includes(path.resolve(STATE_DIR)), `refusing to reset a real state directory: ${STATE_DIR}`);
  await fs.rm(STATE_DIR, { recursive: true, force: true });
  let auto = { enabled: false, url: '' }, port = 8000;
  const calls = [], events = [];
  const run = async (_file, args) => {
    calls.push(args);
    if (args[0] === '-getautoproxyurl') return { stdout: `URL: ${auto.url}\nEnabled: ${auto.enabled ? 'Yes' : 'No'}\n` };
    if (args[0] === '-setautoproxyurl') { rejectEmptyPacUrl(args[0], args[2]); auto.url = args[2]; }
    if (args[0] === '-setautoproxystate') auto.enabled = args[2] === 'on';
    return { stdout: 'Enabled: No\n' };
  };
  const record = async (event, fields) => events.push({ event, ...fields });
  const claims = createRoutingClaimsStore();
  const server = { port: null, setBody(body) { this.body = body; }, async start() { this.port = 8081; }, async stop() { this.port = null; } };
  const controller = pac.createRoutingController({ claims, pacServer: server, proxyPort: () => port, pacPort: 8081, run, select: async s => s ?? 'Wi-Fi', record, ...options });
  t.after(() => controller.stop());
  const suspend = (reason, state) => pac.recordRoutingSuspension({ claims, reason, state, record });
  const rearm = (options = {}) => pac.rearmRouting({ claims, controller, run, record, ...options });
  return { claims, server, controller, calls, events, run, suspend, rearm, auto: () => auto, external: value => { auto = value; }, port: value => { port = value; } };
}

for (const reason of ['daemon_restart', 'daemon_shutdown', 'guardian_recovery']) {
  test(`${reason} retains both claims and re-arms routing`, async t => {
    const f = await fixture(t);
    await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
    await f.controller.set({ client_id: 'b', domains: ['b.test'], durationSeconds: 300 });
    const state = await readState();
    if (reason === 'daemon_restart') {
      await patchState({ pid: 2147483647 });
      await reconcileRuntime({ run: f.run, claims: f.claims, record: async (event, fields) => f.events.push({ event, ...fields }) });
    } else if (reason === 'guardian_recovery') {
      await patchState({ pid: 2147483647, runtime_role: 'daemon' });
      const tick = createGuardian({ read: readState, isAlive: () => false, acquire: async () => async () => {}, restore: opts => pac.clearPacRouting({ ...opts, run: f.run }), record: async () => {} });
      assert.equal((await tick()).action, 'dead_owner_recovered');
    } else {
      await pac.clearPacRouting({ run: f.run });
      await f.suspend(reason, state);
    }
    assert.equal((await f.claims.getSuspension()).reason, reason);
    await clearState();
    await f.rearm();
    assert.equal(f.auto().enabled, true);
    assert.equal(f.auto().url, 'http://127.0.0.1:8081/proxy.pac');
    assert.equal((await f.controller.status()).claims.filter(c => c.state === 'active').length, 2);
    assert.equal(await f.claims.getSuspension(), null);
    assert.equal(f.events.at(-1).event, 'routing_rearmed');
  });
}

test('external VPN changes are preserved, including changes before suspension', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  const state = await readState();
  f.external({ enabled: true, url: 'https://vpn.test/pac' });
  await pac.clearPacRouting({ run: f.run });
  await f.suspend('daemon_shutdown', state);
  const start = f.calls.length;
  await f.rearm();
  assert.deepEqual(f.auto(), { enabled: true, url: 'https://vpn.test/pac' });
  assert.ok(f.calls.slice(start).every(c => c[0].startsWith('-get')));
  assert.equal(f.events.at(-1).details.reason, 'external_change');
  assert.ok(await f.claims.getSuspension());
});

test('no claims clears suspension without networksetup calls', async t => {
  const f = await fixture(t);
  await f.suspend('daemon_restart', { network_service: 'Wi-Fi', pac_url: 'local' });
  await f.rearm();
  assert.equal(f.calls.length, 0);
  assert.equal(await f.claims.getSuspension(), null);
});

test('re-arm retries timeout failures with backoff and rereads external state', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await f.suspend('daemon_restart', { network_service: 'Wi-Fi', pac_url: 'local' });
  const waits = []; let attempts = 0;
  await f.rearm({ controller: { sync: async () => { if (++attempts < 3) throw Object.assign(new Error('timeout'), { code: 'ROUTING_COMMAND_TIMEOUT' }); return f.controller.sync(); } }, wait: async ms => waits.push(ms) });
  assert.equal(attempts, 3);
  assert.deepEqual(waits, [20000, 40000]);
  assert.equal(f.events.filter(e => e.event === 'routing_not_rearmed').length, 2);
});

test('proxyPort function is evaluated on every sync', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  assert.match(f.server.body, /127\.0\.0\.1:8000/);
  f.port(9000); await f.controller.sync();
  assert.match(f.server.body, /127\.0\.0\.1:9000/);
});

test('expired metadata survives sweep and restart but is bounded and excluded from active claims', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 1, now: 1000 });
  assert.equal((await f.claims.sweepExpired({ now: 2000 })).expired.length, 1);
  assert.equal((await f.claims.sweepExpired({ now: 3000 })).expired.length, 0);
  const reopened = createRoutingClaimsStore({ now: () => 3000 });
  assert.equal((await reopened.listClaims()).length, 0);
  assert.equal((await reopened.listClaims({ includeExpired: true }))[0].expired, true);
  await reopened.sweepExpired({ now: 3602001 });
  assert.equal((await reopened.listClaims({ includeExpired: true })).length, 0);
});

test('retained metadata is capped at 256 and the union excludes expired rows', async t => {
  const f = await fixture(t);
  const rows = Array.from({ length: 300 }, (_, i) => ({ claim_id: `id${i}`, client_id: `c${i}`, task_id: null,
    domains: [`d${i}.test`], requested_seconds: 1, created_at: new Date(0).toISOString(), renewed_at: new Date(0).toISOString(), expires_at: new Date(1000 + i).toISOString() }));
  await fs.mkdir(STATE_DIR, { recursive: true });
  await fs.writeFile(`${STATE_DIR}/routing-claims.json`, JSON.stringify({ version: 1, claims: rows }));
  await f.claims.sweepExpired({ now: 2000 });
  const retained = await f.claims.listClaims({ includeExpired: true, now: 2000 });
  assert.equal(retained.length, 256);
  const { unionDomains } = await import('../src/lib/routing-claims.mjs');
  assert.deepEqual(unionDomains(retained), []);
});

test('suspension writes cannot lose concurrent claims from another store instance', async t => {
  const f = await fixture(t);
  const other = createRoutingClaimsStore();
  await Promise.all([
    f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 }),
    other.setSuspension({ reason: 'daemon_restart' }),
  ]);
  assert.equal((await f.claims.listClaims()).length, 1);
  assert.equal((await f.claims.getSuspension()).reason, 'daemon_restart');
});

test('failed re-arm stops after three retries and preserves suspension', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await f.suspend('daemon_restart', { network_service: 'Wi-Fi', pac_url: 'local' });
  let attempts = 0; const waits = [];
  await f.rearm({ controller: { sync: async () => { attempts++; throw Object.assign(new Error('timeout'), { code: 'ROUTING_COMMAND_TIMEOUT' }); } }, wait: async ms => waits.push(ms) });
  assert.equal(attempts, 4);
  assert.deepEqual(waits, [20000, 40000, 60000]);
  assert.ok(await f.claims.getSuspension());
});

test('VPN change during backoff stops re-arm retries', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await f.suspend('daemon_restart', { network_service: 'Wi-Fi', pac_url: 'local' });
  let attempts = 0;
  await f.rearm({ controller: { sync: async () => { attempts++; throw new Error('timeout'); } },
    wait: async () => f.external({ enabled: true, url: 'https://vpn.test/pac' }) });
  assert.equal(attempts, 1);
  assert.equal(f.events.at(-1).details.reason, 'external_change');
});

test('cancelled re-arm cannot begin a later network mutation', async t => {
  const abort = new AbortController();
  let release, entered;
  const gate = new Promise(r => { release = r; });
  const started = new Promise(r => { entered = r; });
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await f.suspend('daemon_restart', { network_service: 'Wi-Fi', pac_url: 'local' });
  const mutations = [];
  const controller = pac.createRoutingController({ claims: f.claims, pacServer: f.server, proxyPort: 9000, pacPort: 9001,
    select: async () => 'Wi-Fi', run: async (file, args, options) => {
      if (args[0] === '-getwebproxy') { entered(); await gate; }
      if (args[0].startsWith('-set')) mutations.push(args);
      return f.run(file, args, options);
    } });
  t.after(() => controller.stop());
  const rearm = f.rearm({ controller, signal: abort.signal });
  await started; abort.abort(); release(); await rearm;
  assert.deepEqual(mutations, []);
});

test('stopped controller keeps claims and refuses timer sync with null engine port', async t => {
  let fire;
  const f = await fixture(t, { setTimer: fn => { fire = fn; return 1; }, clearTimer() {} });
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 1 });
  await f.controller.set({ client_id: 'b', domains: ['b.test'], durationSeconds: 300 });
  await f.controller.stop();
  await pac.clearPacRouting({ run: f.run });
  f.port(null);
  const before = f.calls.length;
  await fire(); await f.controller.sync();
  assert.equal(f.calls.length, before);
  assert.equal((await f.controller.status()).claims.length, 2);
});

test('controller refuses routing when engine has no listening port', async t => {
  const f = await fixture(t); f.port(null);
  await assert.rejects(f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 }), { code: 'PROXY_NOT_RUNNING' });
  assert.ok(f.calls.every(c => !c[0].startsWith('-set')));
});

test('recovery journals pending suspension before restoring system settings', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await patchState({ pid: 2147483647 });
  let pending;
  await reconcileRuntime({ claims: f.claims, record: async () => {}, run: async (file, args, options) => {
    if (args[0].startsWith('-set')) pending = await f.claims.getSuspension();
    return f.run(file, args, options);
  } });
  assert.equal(pending?.phase, 'pending');
  assert.equal((await f.claims.getSuspension()).phase, 'complete');
});

test('pending suspension re-arms only restored settings or the recorded PAC', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  const state = await readState();
  await f.suspend('daemon_restart', state);
  await f.claims.setSuspension({ ...await f.claims.getSuspension(), phase: 'pending' });
  await patchState({ routing_active: false });
  await f.rearm();
  assert.equal(await f.claims.getSuspension(), null);
  assert.equal(f.events.at(-1).event, 'routing_rearmed');
});

test('heartbeat cannot revive retained expired claims', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 1, now: 1000 });
  assert.deepEqual(await f.claims.renewClaimsForClient('a', { now: 2000 }), []);
  assert.equal((await f.claims.listClaims({ now: 2000 })).length, 0);
});


test('stop waits only for the abortable command and forwards a bounded kill policy', async t => {
  const f = await fixture(t);
  await f.claims.upsertClaim({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  let entered;
  const started = new Promise(r => { entered = r; });
  let commandOptions;
  const controller = pac.createRoutingController({ claims: f.claims, pacServer: f.server, proxyPort: 9000, pacPort: 9001,
    select: async () => 'Wi-Fi', run: async (_file, _args, options) => {
      commandOptions = options; entered();
      await new Promise((resolve, reject) => options.signal.addEventListener('abort', () => reject(options.signal.reason), { once: true }));
    } });
  const syncing = controller.sync({ deadline: performance.now() + 500 });
  const rejected = assert.rejects(syncing);
  await started;
  assert.ok(commandOptions.timeout <= 500);
  assert.equal(commandOptions.killSignal, 'SIGKILL');
  await controller.stop(); await rejected;
  assert.equal(commandOptions.signal.aborted, true);
});

test('failed restoration verification retains pending suspension for recovery', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await patchState({ pid: 2147483647 });
  await assert.rejects(reconcileRuntime({ claims: f.claims, record: async () => {},
    run: async (file, args, options) => args[0].startsWith('-set') ? { stdout: '' } : f.run(file, args, options),
  }), { code: 'ROUTING_RECOVERY_FAILED' });
  assert.equal((await f.claims.getSuspension()).phase, 'pending');
  assert.equal((await readState()).routing_active, true);
});

test('pending suspension preserves VPN changes and the prior restoration target', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  const state = await readState();
  await pac.recordRoutingSuspension({ state, claims: f.claims, phase: 'pending', record: async () => {} });
  f.external({ enabled: true, url: 'https://vpn.test/pac' });
  const before = f.calls.length;
  await f.rearm();
  assert.ok(f.calls.slice(before).every(c => c[0].startsWith('-get')));
  assert.equal((await f.claims.getSuspension()).phase, 'pending');
  f.external({ enabled: true, url: state.pac_url });
  await patchState({ routing_active: false });
  await f.rearm();
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: '' });
});

test('guardian persists pending intent before invoking dead-owner restoration', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  await patchState({ pid: 2147483647, runtime_role: 'daemon' });
  const tick = createGuardian({ read: readState, isAlive: () => false, acquire: async () => async () => {}, record: async () => {},
    restore: async options => {
      assert.equal((await f.claims.getSuspension()).phase, 'pending');
      return pac.clearPacRouting({ ...options, run: f.run });
    } });
  assert.equal((await tick()).action, 'dead_owner_recovered');
  assert.equal((await f.claims.getSuspension()).phase, 'complete');
});

test('pending suspension respects an externally disabled recorded PAC', async t => {
  const f = await fixture(t);
  await f.controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 300 });
  const state = await readState();
  await pac.recordRoutingSuspension({ state, claims: f.claims, phase: 'pending', record: async () => {} });
  await patchState({ routing_active: false });
  f.external({ enabled: false, url: state.pac_url });
  const before = f.calls.length;
  await f.rearm();
  assert.ok(f.calls.slice(before).every(c => c[0].startsWith('-get')));
  assert.equal((await f.claims.getSuspension()).phase, 'pending');
});
