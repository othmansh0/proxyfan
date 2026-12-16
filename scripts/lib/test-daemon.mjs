// Test-only helpers for starting a real isolated daemon on a busy Mac.
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { scaled } from './test-timing.mjs';

const PORT_RACE = /EADDRINUSE|address already in use/i;
const exited = child => child.exitCode != null || child.signalCode != null;

/** Free loopback ports, all held at once so they are distinct, then released for the daemon. */
export async function reservePorts(count = 3) {
  const servers = Array.from({ length: count }, () => net.createServer());
  try {
    await Promise.all(servers.map(server => new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); })));
    return servers.map(server => server.address().port);
  } finally { await Promise.all(servers.map(server => new Promise(resolve => server.listening ? server.close(() => resolve()) : resolve()))); }
}

/**
 * Starts a daemon on reserved ports and waits until isReady(child, ports) is truthy.
 * spawnDaemon(ports) returns a ChildProcess with an `errors` string of its stderr.
 * Another process can take a reserved port before the daemon binds it, so a
 * daemon that exits with EADDRINUSE is started again on fresh ports. Any other
 * exit, or no readiness within readyMs, throws with the daemon's stderr.
 */
export async function startDaemonWithRetry({ spawnDaemon, isReady, attempts = 3, readyMs = scaled(20_000), pollMs = 50, reserve = reservePorts }) {
  for (let attempt = 1; ; attempt++) {
    const ports = await reserve(3);
    const child = spawnDaemon(ports);
    const closed = new Promise(resolve => child.once('close', resolve));
    const deadline = Date.now() + readyMs;
    let last;
    for (;;) {
      if (exited(child)) {
        await Promise.race([closed, delay(1000)]); // Collect the rest of stderr.
        if (attempt < attempts && PORT_RACE.test(child.errors)) break;
        throw new Error(`Daemon exited before it was ready (attempt ${attempt}): ${child.errors}`);
      }
      try { const ready = await isReady(child, ports); if (ready) return { child, ports, ready }; } catch (error) { last = error; }
      if (Date.now() >= deadline) {
        child.kill('SIGKILL');
        throw new Error(`Daemon readiness deadline exceeded after ${readyMs} ms${last ? ` (${last.message})` : ''}: ${child.errors}`);
      }
      await delay(pollMs);
    }
  }
}
