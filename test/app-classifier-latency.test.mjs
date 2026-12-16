import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppClassifier } from '../src/lib/app-identity.mjs';
import { AppProxyGateway } from '../src/lib/app-gateway.mjs';

// Every fake here is injected: no lsof, ps, simctl or Simulator is touched.
const RUNTIME = '/runtime/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS.simruntime/Contents/Resources/RuntimeRoot/Applications/MobileSafari.app';
const SLACK = '/Applications/Slack.app/Contents/MacOS/Slack';
const sock = (port) => ({ remoteAddress: '127.0.0.1', remotePort: port, localPort: 8083 });
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fixture({ owners, executables, verify, ...options }) {
  const calls = { verify: 0, lsof: 0, ps: 0 };
  const classify = createAppClassifier({ appPath: RUNTIME, realpath: async (value) => value,
    verifyProcess: async (pid) => { calls.verify += 1; return verify(pid); },
    execute: async (file, args) => {
      if (file === '/usr/sbin/lsof') {
        calls.lsof += 1;
        return { stdout: Object.entries(owners).map(([port, pid]) => `p${pid}\nf1\nn127.0.0.1:${port}->127.0.0.1:8083`).join('\n') };
      }
      assert.equal(file, '/bin/ps');
      calls.ps += 1;
      return { stdout: `${executables[Number(args[1])]}\n` };
    }, ...options });
  return { classify, calls };
}

// Resolves with the identity, or 'pending' if it has not settled within `ms`.
const within = (promise, ms) => Promise.race([promise, delay(ms).then(() => 'pending')]);

test('a connection decided by its path never waits for a slow check in the same batch', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const { classify } = fixture({ owners: { 50001: 100, 50002: 200 }, executables: { 100: `${RUNTIME}/MobileSafari`, 200: SLACK },
    verify: () => gate.then(() => true) });
  const safari = classify(sock(50001));
  const slack = classify(sock(50002));
  assert.equal(await within(slack, 500), 'other', 'an unrelated Mac app must not wait behind simctl');
  assert.equal(await within(safari, 50), 'pending');
  release();
  assert.equal(await safari, 'selected');
  assert.equal(classify.status().pending, 0);
});

test('a slow check from an earlier batch does not hold up later batches', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const { classify, calls } = fixture({ owners: { 50001: 100, 50002: 200, 50003: 300 },
    executables: { 100: `${RUNTIME}/MobileSafari`, 200: SLACK, 300: SLACK }, verify: () => gate.then(() => true) });
  const safari = classify(sock(50001));
  await delay(20);
  assert.equal(await within(classify(sock(50002)), 500), 'other');
  assert.equal(await within(classify(sock(50003)), 500), 'other');
  assert.equal(calls.lsof, 3, 'each batch still takes a fresh socket snapshot');
  release();
  assert.equal(await safari, 'selected');
});

test('the slow check runs once per pid and executable and is shared by concurrent connections', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const { classify, calls } = fixture({ owners: { 50001: 100, 50002: 100, 50003: 100 },
    executables: { 100: `${RUNTIME}/MobileSafari` }, verify: () => gate.then(() => true) });
  const first = classify(sock(50001));
  await delay(20);
  const second = classify(sock(50002)); // a later batch while the first check is still running
  await delay(20);
  release();
  assert.deepEqual(await Promise.all([first, second]), ['selected', 'selected']);
  assert.equal(await classify(sock(50003)), 'selected');
  assert.equal(calls.verify, 1, 'simctl spawn must not re-run for a cached pid decision');
  assert.equal(calls.lsof, 3, 'socket ownership is never cached');
});

test('a cached decision expires, is bounded, and is never reused for a different executable', async () => {
  const executables = { 100: `${RUNTIME}/MobileSafari`, 101: `${RUNTIME}/MobileSafari`, 102: `${RUNTIME}/MobileSafari` };
  const verified = [];
  const { classify, calls } = fixture({ owners: { 50001: 100, 50002: 101, 50003: 102 }, executables,
    verify: (pid) => { verified.push(pid); return true; }, verifyTtlMs: 60, maxVerified: 2 });
  assert.equal(await classify(sock(50001)), 'selected');
  // Same pid, now a different executable (pid reuse): the decision must not carry over.
  executables[100] = `${RUNTIME}/../Other.app/Other`;
  assert.equal(await classify(sock(50001)), 'other');
  executables[100] = `${RUNTIME}/MobileSafari`;
  assert.equal(await classify(sock(50001)), 'selected');
  assert.equal(calls.verify, 1, 'the original pid+executable entry is still cached');
  await classify(sock(50002));
  await classify(sock(50003)); // third entry evicts the oldest (pid 100)
  assert.equal(await classify(sock(50001)), 'selected');
  assert.deepEqual(verified, [100, 101, 102, 100], 'the cache holds at most maxVerified entries');
  await delay(80);
  assert.equal(await classify(sock(50001)), 'selected');
  assert.equal(verified.at(-1), 100);
  assert.equal(calls.verify, 5, 'an expired decision is checked again');
});

test('a failed or timed-out check stays fail-open and is not cached', async () => {
  let fail = true;
  const { classify, calls } = fixture({ owners: { 50001: 100 }, executables: { 100: `${RUNTIME}/MobileSafari` },
    verify: async () => { if (fail) throw Object.assign(new Error('simctl timed out'), { killed: true }); return true; } });
  assert.equal(await classify(sock(50001)), 'unknown');
  assert.equal(classify.status().unknown_reasons.process_verification_failed, 1);
  fail = false;
  assert.equal(await classify(sock(50001)), 'selected');
  assert.equal(calls.verify, 2);
});

test('slow checks still count toward the queue limit', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const { classify } = fixture({ owners: { 50001: 100, 50002: 101 }, maxPending: 2,
    executables: { 100: `${RUNTIME}/MobileSafari`, 101: `${RUNTIME}/MobileSafari` }, verify: () => gate.then(() => true) });
  const waiting = [classify(sock(50001)), classify(sock(50002))];
  await delay(20);
  assert.equal(await classify(sock(50001)), 'unknown');
  assert.equal(classify.status().unknown_reasons.queue_full, 1);
  release();
  assert.deepEqual(await Promise.all(waiting), ['selected', 'selected']);
  assert.equal(classify.status().pending, 0);
});

// A minimal stand-in for an engine-bound socket: the gateway reads only
// localPort and the connect/close events.
function fakeSocket(localPort) {
  const listeners = {};
  return { localPort, once: (event, fn) => { (listeners[event] ??= []).push(fn); },
    emit: (event) => { for (const fn of listeners[event]?.splice(0) ?? []) fn(); } };
}

test('a closing routed socket does not unroute a newer socket that reused its port', () => {
  const gateway = new AppProxyGateway({ proxyPort: 1, classify: async () => 'other' });
  const older = fakeSocket(61000);
  gateway.markRouted(older);
  assert.equal(gateway.isRouted(61000), true);
  const newer = fakeSocket(61000);
  gateway.markRouted(newer);
  older.emit('close');
  assert.equal(gateway.isRouted(61000), true, 'the newer connection keeps its attribution');
  newer.emit('close');
  assert.equal(gateway.isRouted(61000), false);
});

test('a routed socket that connects later is tracked once connected and stop() clears every port', async () => {
  const gateway = new AppProxyGateway({ proxyPort: 1, classify: async () => 'other' });
  await gateway.start(0);
  const later = fakeSocket(undefined);
  gateway.markRouted(later);
  later.localPort = 61001;
  later.emit('connect');
  gateway.markRouted(fakeSocket(61002));
  assert.equal(gateway.isRouted(61001), true);
  assert.equal(gateway.isRouted(61002), true);
  await gateway.stop({ graceMs: 0 });
  assert.equal(gateway.isRouted(61001), false);
  assert.equal(gateway.isRouted(61002), false);
});
