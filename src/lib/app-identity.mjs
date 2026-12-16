import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { promises as fs } from 'node:fs';
import path from 'node:path';

const executeFile = promisify(execFile);

export function findConnectionOwner(output, clientPort, proxyPort) {
  let pid = null;
  for (const line of output.split('\n')) {
    if (line.startsWith('p')) pid = Number(line.slice(1));
    if (!line.startsWith('n') || !Number.isSafeInteger(pid) || pid < 1) continue;
    const endpoints = line.slice(1).split('->');
    if (endpoints.length !== 2) continue;
    if (endpoints[0] === `127.0.0.1:${clientPort}` && endpoints[1] === `127.0.0.1:${proxyPort}`) return pid;
  }
  return null;
}

// A reinstalled app keeps its bundle directory name (and Simulator); only the
// container UUID changes. Anything else cannot be the selected app.
function reinstallCandidate(actual, selected) {
  if (path.basename(path.dirname(actual)) !== path.basename(selected)) return false;
  const device = simulatorDeviceUdid(selected);
  return !device || simulatorDeviceUdid(actual) === device;
}

// WebKit's networking process inside a Simulator runtime; the Mac's own is not counted.
const WEBKIT_NETWORKING = /(?:\.simruntime|\/CoreSimulator)\/.*\/(?:NetworkingExtension\.appex|com\.apple\.WebKit\.Networking(?:\.xpc)?)\//;

export function createAppClassifier({
  appPath, resolveAppPath, verifyProcess = async () => true,
  execute = executeFile, realpath = fs.realpath, maxPending = 128,
  verifyTtlMs = 5_000, negativeVerifyTtlMs = 2_000, maxVerified = 256, now = Date.now,
}) {
  let selectedPath = path.resolve(appPath);
  let draining = false;
  let pending = 0;
  const queue = [];
  const counts = { selected: 0, other: 0, unknown: 0 };
  const reasons = {};
  // `other` connections from WebKit's networking process: web content (Safari,
  // web views) that app-only capture cannot attribute.
  let webkitNetworking = 0;
  let lastUnknownAt = null;
  let pathRefreshes = 0;
  // `simctl spawn` results, keyed by pid and executable path so a reused pid
  // running another binary is checked again. Runtime (system) apps share one
  // path across Simulators, so a pid reused by another Simulator's process is
  // trusted for at most `verifyTtlMs`; a "no" is kept for at most 2 s.
  // Concurrent connections share one in-flight check; failures are not kept,
  // so they stay fail-open.
  const verified = new Map();
  const verify = (pid, executable) => {
    const key = `${pid}\0${executable}`;
    const hit = verified.get(key);
    if (hit && now() - hit.at < (hit.positive === false ? Math.min(verifyTtlMs, negativeVerifyTtlMs) : verifyTtlMs)) return hit.result;
    verified.delete(key);
    while (verified.size && verified.size >= maxVerified) verified.delete(verified.keys().next().value);
    const entry = { at: Infinity, result: Promise.resolve().then(() => verifyProcess(pid)) };
    entry.result.then((value) => { entry.at = now(); entry.positive = Boolean(value); },
      () => { if (verified.get(key) === entry) verified.delete(key); });
    verified.set(key, entry);
    return entry.result;
  };

  function finish(job, identity, reason) {
    if (job.queued) { pending -= 1; job.queued = false; }
    counts[identity] += 1;
    if (identity === 'unknown') {
      lastUnknownAt = Date.now();
      reasons[reason] = (reasons[reason] ?? 0) + 1;
    }
    job.resolve(identity);
  }

  async function drain() {
    // Each batch gets a fresh socket snapshot. Do not cache owner/PID decisions
    // across batches: ports and process IDs can be reused after an app exits.
    // Only the slow process check is cached (see `verify`). Batches wait for
    // the socket lookup alone: a connection's own classification never holds
    // up the next batch, so a slow check cannot stall unrelated connections.
    while (queue.length) {
      const batch = queue.splice(0, maxPending);
      const groups = Map.groupBy(batch, (job) => job.socket.localPort);
      for (const [port, jobs] of groups) {
        let stdout;
        try {
          ({ stdout } = await execute('/usr/sbin/lsof', [
            '-nP', '-a', `-iTCP:${port}`, '-sTCP:ESTABLISHED', '-Fpn',
          ], { timeout: 2000, maxBuffer: 256 * 1024 }));
        } catch {
          for (const job of jobs) finish(job, 'unknown', 'socket_lookup_failed');
          continue;
        }
        const processes = new Map(), webkitPids = new Set();
        let refresh;
        const inspect = async (pid) => {
          try {
            // The executable path is the cheap check and runs first: only the
            // selected bundle's main executable can be the selected app
            // (extensions and helpers live deeper in the bundle). `simctl spawn`
            // takes seconds, so it runs only when the path cannot decide.
            const result = await execute('/bin/ps', ['-p', String(pid), '-o', 'comm='], { timeout: 1000, maxBuffer: 16 * 1024 });
            const executable = result.stdout.trim();
            if (!path.isAbsolute(executable)) return 'unknown';
            const actual = await realpath(executable);
            if (WEBKIT_NETWORKING.test(actual)) webkitPids.add(pid);
            let selected = await realpath(selectedPath).catch(() => null);
            if (selected && path.dirname(actual) === selected) {
              // A user-installed app lives in its own Simulator's container, so
              // the path also proves the device. Runtime (system) apps are shared
              // by every Simulator of that runtime and still need the process check.
              if (simulatorDeviceUdid(selected)) return 'selected';
              return await verify(pid, actual) ? 'selected' : 'other';
            }
            if (!resolveAppPath || !reinstallCandidate(actual, selected ?? selectedPath)) return 'other';
            // A Simulator reinstall can replace the app container. Re-resolve
            // only after verifying the selected Simulator and bundle process.
            if (!await verify(pid, actual)) return 'other';
            refresh ??= Promise.resolve().then(resolveAppPath).then((value) => {
              selectedPath = path.resolve(value);
              pathRefreshes += 1;
              return realpath(selectedPath);
            });
            selected = await refresh;
            return path.dirname(actual) === selected ? 'selected' : 'other';
          } catch { return 'unknown'; }
        };
        for (const job of jobs) {
          const pid = findConnectionOwner(stdout, job.socket.remotePort, port);
          if (!pid) { finish(job, 'unknown', 'socket_owner_missing'); continue; }
          if (!processes.has(pid)) processes.set(pid, inspect(pid));
          void processes.get(pid).then((identity) => {
            if (identity === 'other' && webkitPids.has(pid)) webkitNetworking += 1;
            finish(job, identity, 'process_verification_failed');
          });
        }
      }
    }
    draining = false;
  }

  const classify = (socket) => new Promise((resolve) => {
    const job = { socket, resolve };
    if (socket.remoteAddress !== '127.0.0.1' || !socket.remotePort || !socket.localPort) {
      finish(job, 'unknown', 'unsupported_socket'); return;
    }
    if (pending >= maxPending) { finish(job, 'unknown', 'queue_full'); return; }
    pending += 1;
    job.queued = true;
    queue.push(job);
    if (!draining) {
      draining = true;
      queueMicrotask(() => void drain());
    }
  });
  classify.status = () => ({
    pending, max_pending: maxPending, connections: { ...counts }, unknown_reasons: { ...reasons },
    app_path_refreshes: pathRefreshes, webkit_networking_count: webkitNetworking,
    coverage: lastUnknownAt && Date.now() - lastUnknownAt < 60_000 ? 'degraded' : counts.selected ? 'observed' : 'unverified',
    last_unknown_at: lastUnknownAt ? new Date(lastUnknownAt).toISOString() : null,
  });
  return classify;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function simulatorDeviceUdid(executable) {
  const value = String(executable ?? '').match(/\/CoreSimulator\/Devices\/([^/]+)\//)?.[1];
  return value && UUID.test(value) ? value.toUpperCase() : null;
}

// Returns cached data immediately; subprocesses never hold up capture. Cache
// entries belong to live socket objects (not reusable ephemeral port numbers).
export function createDeviceResolver({ execute = executeFile, maxPending = 128 } = {}) {
  const cache = new WeakMap();
  let queue = [], running = false, pending = 0, degraded = 0;
  async function drain() {
    while (queue.length) {
      const batch = queue; queue = [];
      const groups = Map.groupBy(batch, socket => socket.localPort);
      for (const [port, sockets] of groups) {
        try {
          const { stdout } = await execute('/usr/sbin/lsof', ['-nP', '-a', `-iTCP:${port}`, '-sTCP:ESTABLISHED', '-Fpn'], { timeout: 2000, maxBuffer: 256 * 1024 });
          const processes = new Map();
          await Promise.all(sockets.map(async socket => {
            const pid = findConnectionOwner(stdout, socket.remotePort, port);
            if (!pid) { degraded++; return; }
            if (!processes.has(pid)) processes.set(pid, execute('/bin/ps', ['-p', String(pid), '-o', 'comm='], { timeout: 1000, maxBuffer: 16 * 1024 })
              .then(result => simulatorDeviceUdid(result.stdout.trim())).catch(() => null));
            const udid = await processes.get(pid);
            cache.set(socket, udid);
            if (!udid) degraded++;
          }));
        } catch { degraded += sockets.length; }
        pending -= sockets.length;
      }
    }
    running = false;
  }
  const resolve = socket => {
    if (!socket || typeof socket !== 'object') { degraded++; return null; }
    if (cache.has(socket)) return cache.get(socket);
    cache.set(socket, null);
    if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(socket.remoteAddress) || !socket.localPort || !socket.remotePort || pending >= maxPending) { degraded++; return null; }
    pending++; queue.push(socket);
    if (!running) { running = true; queueMicrotask(() => void drain()); }
    return null;
  };
  resolve.status = () => ({ pending, degraded });
  return resolve;
}
