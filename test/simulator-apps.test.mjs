// One `launchctl list` per Simulator for concurrent pid checks. `execute` is an
// injected fake with manual promise control; no real simctl runs here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { simulatorProcessVerifier, launchctlHasApp } from '../src/lib/simulator-apps.mjs';

const BUNDLE = 'com.example.app';
const listing = (...pids) => ['PID\tStatus\tLabel', ...pids.map((pid) => `${pid}\t0\tUIKitApplication:${BUNDLE}[ab12][rb-legacy]`)].join('\n');

function fakeExecute() {
  const calls = [];
  const execute = (file, args, options) => new Promise((resolve, reject) => { calls.push({ file, args, options, resolve, reject }); });
  return { calls, execute, answer: (index, stdout) => calls[index].resolve({ stdout, stderr: '' }), fail: (index) => calls[index].reject(new Error('simctl spawn failed')) };
}
const tick = () => new Promise((resolve) => setImmediate(resolve));
const verifier = (execute, udid = 'DEV-1') => simulatorProcessVerifier({ device: { udid }, bundle_id: BUNDLE, developerDir: '/Xcode' }, { execute });

test('launchctlHasApp matches the pid and the UIKit label only', () => {
  const out = `${listing(101)}\n202\t0\tUIKitApplication:com.other.app[x]\n-\t0\tcom.apple.thing`;
  assert.equal(launchctlHasApp(out, 101, BUNDLE), true);
  assert.equal(launchctlHasApp(out, 202, BUNDLE), false);
  assert.equal(launchctlHasApp(out, 303, BUNDLE), false);
  assert.equal(launchctlHasApp('', 101, BUNDLE), false);
});

test('concurrent pids found in one listing share a single simctl spawn', async () => {
  const fake = fakeExecute();
  const verify = verifier(fake.execute);
  const results = Promise.all([1, 2, 3, 4, 5].map((pid) => verify(pid)));
  await tick();
  assert.equal(fake.calls.length, 1);
  assert.deepEqual(fake.calls[0].args, ['simctl', 'spawn', 'DEV-1', 'launchctl', 'list']);
  assert.equal(fake.calls[0].options.env.DEVELOPER_DIR, '/Xcode');
  fake.answer(0, listing(1, 2, 3, 4, 5));
  assert.deepEqual(await results, [true, true, true, true, true]);
  assert.equal(fake.calls.length, 1);
});

test('a "no" comes only from a listing that started after the check', async () => {
  const fake = fakeExecute();
  const verify = verifier(fake.execute);
  const first = verify(1);
  await tick();
  const late = [verify(2), verify(3)];   // join the running listing, which may predate them
  await tick();
  assert.equal(fake.calls.length, 1);
  fake.answer(0, listing(1, 3));
  assert.equal(await first, true);
  assert.equal(await late[1], true);     // a "yes" from the older listing is final
  await tick();
  assert.equal(fake.calls.length, 2, 'exactly one more listing for the missing pid');
  fake.answer(1, listing(1, 3));
  assert.equal(await late[0], false);
  assert.equal(fake.calls.length, 2);

  // A pid missing from a fresh listing is a plain "no", with no retry.
  const fresh = verify(9);
  await tick();
  assert.equal(fake.calls.length, 3);
  fake.answer(2, listing(1));
  assert.equal(await fresh, false);
  await tick();
  assert.equal(fake.calls.length, 3);
});

test('a pid that appears in the follow-up listing is a "yes"', async () => {
  const fake = fakeExecute();
  const verify = verifier(fake.execute);
  const first = verify(1);
  await tick();
  const late = verify(2);
  await tick();
  fake.answer(0, listing(1));
  assert.equal(await first, true);
  await tick();
  fake.answer(1, listing(1, 2));
  assert.equal(await late, true);
});

test('a failed listing rejects every waiter and the next check spawns again', async () => {
  const fake = fakeExecute();
  const verify = verifier(fake.execute);
  const waiters = [verify(1), verify(2), verify(3)].map((promise) => promise.then(() => 'resolved', (error) => error.message));
  await tick();
  assert.equal(fake.calls.length, 1);
  fake.fail(0);
  assert.deepEqual(await Promise.all(waiters), ['simctl spawn failed', 'simctl spawn failed', 'simctl spawn failed']);
  await tick();
  assert.equal(fake.calls.length, 1, 'a failure does not start a listing nobody needs');
  const next = verify(1);
  await tick();
  assert.equal(fake.calls.length, 2);
  fake.answer(1, listing(1));
  assert.equal(await next, true);
});

test('verifiers for the same Simulator share; different Simulators do not', async () => {
  const fake = fakeExecute();
  const a = verifier(fake.execute, 'DEV-A');
  const a2 = verifier(fake.execute, 'DEV-A');
  const b = verifier(fake.execute, 'DEV-B');
  const results = Promise.all([a(1), a2(1), b(1)]);
  await tick();
  assert.equal(fake.calls.length, 2);
  assert.deepEqual(fake.calls.map((call) => call.args[2]).sort(), ['DEV-A', 'DEV-B']);
  fake.answer(0, listing(1));
  fake.answer(1, listing(1));
  assert.deepEqual(await results, [true, true, true]);
});
