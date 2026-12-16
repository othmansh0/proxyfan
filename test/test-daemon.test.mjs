import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { reservePorts, startDaemonWithRetry } from '../scripts/lib/test-daemon.mjs';

// A fake daemon child: `exit` describes how it ends right after spawning.
function fakeChild({ exit = null, errors = '' } = {}) {
  const child = Object.assign(new EventEmitter(), { exitCode: null, signalCode: null, errors, killed: [] });
  child.kill = signal => { child.killed.push(signal); child.signalCode = signal; setImmediate(() => child.emit('close', null, signal)); return true; };
  if (exit !== null) { child.exitCode = exit; setImmediate(() => child.emit('close', exit, null)); }
  return child;
}
function sequence(...lists) { let index = 0; return async () => lists[index++]; }

test('reservePorts returns distinct free ports that are not the production ports', async () => {
  const ports = await reservePorts(3);
  assert.equal(new Set(ports).size, 3);
  assert.ok(ports.every(port => Number.isInteger(port) && port > 0 && ![8080, 8081, 8082].includes(port)));
});

test('a daemon that lost a port race is restarted on fresh ports', async () => {
  const spawned = [];
  const children = [fakeChild({ exit: 1, errors: 'Error: listen EADDRINUSE: address already in use 127.0.0.1:5001' }), fakeChild()];
  const started = await startDaemonWithRetry({
    reserve: sequence([5001, 5002, 5003], [6001, 6002, 6003]),
    spawnDaemon: ports => { spawned.push(ports); return children[spawned.length - 1]; },
    isReady: child => child === children[1] && { token: 'ready' }, readyMs: 1000, pollMs: 1,
  });
  assert.deepEqual(spawned, [[5001, 5002, 5003], [6001, 6002, 6003]]);
  assert.equal(started.child, children[1]);
  assert.deepEqual(started.ports, [6001, 6002, 6003]);
  assert.deepEqual(started.ready, { token: 'ready' });
});

test('a daemon that fails for another reason is not retried', async () => {
  let calls = 0;
  await assert.rejects(startDaemonWithRetry({
    reserve: sequence([1, 2, 3]), spawnDaemon: () => { calls += 1; return fakeChild({ exit: 1, errors: 'TypeError: boom in startup' }); },
    isReady: () => false, readyMs: 1000, pollMs: 1,
  }), /boom in startup/);
  assert.equal(calls, 1);
});

test('port races are retried only a bounded number of times', async () => {
  let calls = 0;
  await assert.rejects(startDaemonWithRetry({
    reserve: async () => [1, 2, 3], spawnDaemon: () => { calls += 1; return fakeChild({ exit: 1, errors: 'EADDRINUSE' }); },
    isReady: () => false, attempts: 3, readyMs: 1000, pollMs: 1,
  }), /EADDRINUSE/);
  assert.equal(calls, 3);
});

test('a daemon that never becomes ready times out and is killed', async () => {
  const child = fakeChild({ errors: 'still starting' });
  const started = Date.now();
  await assert.rejects(startDaemonWithRetry({
    reserve: sequence([1, 2, 3]), spawnDaemon: () => child,
    isReady: async () => { throw new Error('handshake missing'); }, readyMs: 50, pollMs: 5,
  }), error => /readiness deadline/.test(error.message) && /still starting/.test(error.message) && /handshake missing/.test(error.message));
  assert.ok(Date.now() - started >= 50);
  assert.deepEqual(child.killed, ['SIGKILL']);
});
