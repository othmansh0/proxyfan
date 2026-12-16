import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppClassifier, findConnectionOwner } from '../src/lib/app-identity.mjs';

test('socket ownership uses the exact client-to-proxy connection rather than the proxy process', () => {
  const output = 'p100\nn127.0.0.1:8080->127.0.0.1:50000\np200\nn127.0.0.1:50000->127.0.0.1:8080\n';
  assert.equal(findConnectionOwner(output, 50000, 8080), 200);
  assert.equal(findConnectionOwner(output, 50001, 8080), null);
});

test('app classification verifies executable containment inside the selected app bundle', async () => {
  for (const [executable, expected] of [
    ['/sim/Selected.app/Selected', 'selected'],
    ['/sim/Selected.app.evil/Selected', 'other'],
    ['/other-sim/Selected.app/Selected', 'other'],
  ]) {
    const classify = createAppClassifier({ appPath: '/sim/Selected.app', realpath: async (value) => value,
      execute: async (file, args, options) => {
        assert.ok(options.timeout <= 2000);
        if (file === '/usr/sbin/lsof') {
          assert.ok(args.includes('-iTCP:8080'));
          return { stdout: 'p200\nn127.0.0.1:50000->127.0.0.1:8080\n' };
        }
        assert.equal(file, '/bin/ps');
        assert.deepEqual(args, ['-p', '200', '-o', 'comm=']);
        return { stdout: executable };
      } });
    assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8080 }), expected);
  }
});

test('a burst shares a fresh socket snapshot and process verification instead of dropping the 17th connection', async () => {
  let socketLookups = 0, processChecks = 0;
  const classify = createAppClassifier({ appPath: '/sim/Selected.app', realpath: async (value) => value,
    verifyProcess: async () => { processChecks += 1; return true; },
    execute: async (file) => {
      if (file === '/usr/sbin/lsof') {
        socketLookups += 1;
        return { stdout: 'p200\n' + Array.from({ length: 64 }, (_, i) => `n127.0.0.1:${50000 + i}->127.0.0.1:8083\n`).join('') };
      }
      return { stdout: '/sim/Selected.app/Selected' };
    } });
  const result = await Promise.all(Array.from({ length: 64 }, (_, i) => classify({ remoteAddress: '127.0.0.1', remotePort: 50000 + i, localPort: 8083 })));
  assert.ok(result.every((value) => value === 'selected'));
  assert.equal(socketLookups, 1);
  assert.equal(processChecks, 1);
  assert.equal(classify.status().pending, 0);
  assert.equal(classify.status().coverage, 'observed');
  await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 });
  assert.equal(socketLookups, 2, 'later connections must not reuse stale port ownership');
  assert.equal(processChecks, 1, 'the slow process check is cached per pid and executable (see app-classifier-latency)');
});

test('PID identity does not outlive the short cache: a replaced process with the same pid and path is checked again', async () => {
  let clock = 1_000_000, processChecks = 0, alive = true;
  const classify = createAppClassifier({ appPath: '/sim/Selected.app', realpath: async (value) => value, now: () => clock,
    verifyProcess: async () => { processChecks += 1; return alive; },
    execute: async (file) => ({ stdout: file === '/usr/sbin/lsof' ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n' : '/sim/Selected.app/Selected' }) });
  const socket = { remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 };
  assert.equal(await classify(socket), 'selected');
  assert.equal(processChecks, 1);
  alive = false; // the selected process exits; another Simulator's process reuses pid 200 and the same runtime path
  clock += 5_000;
  assert.equal(await classify(socket), 'other', 'a batch after the 5 s cache checks the process again');
  assert.equal(processChecks, 2, 'PID identity must not outlive the short cache');
  clock += 2_000;
  alive = true;
  assert.equal(await classify(socket), 'selected', 'a negative result is kept for at most 2 s');
  assert.equal(processChecks, 3);
  clock += 1_000;
  assert.equal(await classify(socket), 'selected');
  assert.equal(processChecks, 3, 'a positive result is still reused within 5 s');
});

test('reinstall refreshes the bundle path only for a positively verified selected Simulator process', async () => {
  let refreshes = 0;
  for (const allowed of [true, false]) {
    const classify = createAppClassifier({ appPath: '/sim/old/Selected.app',
      resolveAppPath: async () => { refreshes += 1; return '/sim/new/Selected.app'; },
      verifyProcess: async () => allowed, realpath: async (value) => {
        if (value === '/sim/old/Selected.app') throw Object.assign(new Error('Removed container'), { code: 'ENOENT' });
        return value;
      },
      execute: async (file) => ({ stdout: file === '/usr/sbin/lsof'
        ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n' : '/sim/new/Selected.app/Selected' }) });
    assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 }), allowed ? 'selected' : 'other');
  }
  assert.equal(refreshes, 1);
});

test('bounded attribution overload is visible and never grants inspection', async () => {
  let release;
  const waiting = new Promise((resolve) => { release = resolve; });
  const classify = createAppClassifier({ appPath: '/sim/Selected.app', maxPending: 2,
    execute: async () => { await waiting; throw new Error('fixture timeout'); } });
  const socket = { remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 };
  const pending = [classify(socket), classify(socket)];
  assert.equal(await classify(socket), 'unknown');
  release();
  assert.deepEqual(await Promise.all(pending), ['unknown', 'unknown']);
  assert.equal(classify.status().coverage, 'degraded');
  assert.equal(classify.status().unknown_reasons.queue_full, 1);
  assert.equal(classify.status().unknown_reasons.socket_lookup_failed, 2);
});

test('unavailable attribution or a non-loopback client never grants inspection', async () => {
  const classify = createAppClassifier({ appPath: '/sim/Selected.app', execute: async () => { throw new Error('Not permitted'); } });
  assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8080 }), 'unknown');
  assert.equal(await classify({ remoteAddress: '192.0.2.1', remotePort: 50000, localPort: 8080 }), 'unknown');
});

test('a process from a different Simulator cannot be inspected even with the same bundle path', async () => {
  // Runtime (system) apps share one bundle path across every Simulator of a
  // runtime, so the path match alone must not select them.
  for (const allowed of [false, true]) {
    const classify = createAppClassifier({ appPath: '/runtime/Safari.app',
      verifyProcess: async () => allowed, realpath: async (value) => value,
      execute: async (file) => ({ stdout: file === '/usr/sbin/lsof'
        ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n' : '/runtime/Safari.app/Safari' }),
    });
    assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 }), allowed ? 'selected' : 'other');
  }
});

const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const container = (uuid) => `/Users/x/Library/Developer/CoreSimulator/Devices/${UDID}/data/Containers/Bundle/Application/${uuid}/Selected.app`;

test('a user-installed app is selected by its container path without the slow simctl process check', async () => {
  const classify = createAppClassifier({ appPath: container('A'), realpath: async (value) => value,
    resolveAppPath: async () => assert.fail('no refresh for a matching path'),
    verifyProcess: async () => assert.fail('simctl spawn must not run for a path match'),
    execute: async (file) => ({ stdout: file === '/usr/sbin/lsof'
      ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n' : `${container('A')}/Selected` }) });
  assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 }), 'selected');
});

test('unrelated Mac processes and app extensions are rejected without the simctl process check', async () => {
  for (const executable of ['/Applications/Safari.app/Contents/MacOS/Safari', `${container('A')}/PlugIns/Widget.appex/Widget`,
    `/Users/x/Library/Developer/CoreSimulator/Devices/${UDID}/data/Containers/Bundle/Application/B/Other.app/Other`]) {
    const classify = createAppClassifier({ appPath: container('A'), realpath: async (value) => value,
      resolveAppPath: async () => assert.fail('no refresh for an unrelated process'),
      verifyProcess: async () => assert.fail(`simctl spawn must not run for ${executable}`),
      execute: async (file) => ({ stdout: file === '/usr/sbin/lsof'
        ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n' : executable }) });
    assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 }), 'other');
  }
});

test('a reinstalled app on another Simulator is never a reinstall candidate', async () => {
  const other = '11111111-2222-3333-4444-555555555555';
  const classify = createAppClassifier({ appPath: container('A'), realpath: async (value) => value,
    resolveAppPath: async () => assert.fail('no refresh for another Simulator'),
    verifyProcess: async () => assert.fail('simctl spawn must not run for another Simulator'),
    execute: async (file) => ({ stdout: file === '/usr/sbin/lsof' ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\n'
      : `/Users/x/Library/Developer/CoreSimulator/Devices/${other}/data/Containers/Bundle/Application/C/Selected.app/Selected` }) });
  assert.equal(await classify({ remoteAddress: '127.0.0.1', remotePort: 50000, localPort: 8083 }), 'other');
});

test('connections from WebKit\'s networking process are counted, and still classified as other', async () => {
  const runtime = '/Library/Developer/CoreSimulator/Volumes/iOS_23A343/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 26.0.simruntime/Contents/Resources/RuntimeRoot';
  const executables = {
    200: `${runtime}/System/Library/ExtensionKit/Extensions/NetworkingExtension.appex/NetworkingExtension`,
    201: `${runtime}/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/com.apple.WebKit.Networking`,
    202: `${runtime}/usr/libexec/nsurlsessiond`,
    203: '/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking',
  };
  const classify = createAppClassifier({ appPath: container('A'), realpath: async (value) => value,
    verifyProcess: async () => assert.fail('simctl spawn must not run for WebKit'),
    execute: async (file, args) => ({ stdout: file === '/usr/sbin/lsof'
      ? 'p200\nn127.0.0.1:50000->127.0.0.1:8083\np201\nn127.0.0.1:50001->127.0.0.1:8083\np202\nn127.0.0.1:50002->127.0.0.1:8083\np203\nn127.0.0.1:50003->127.0.0.1:8083\n'
      : executables[args[1]] }) });
  const results = await Promise.all([50000, 50001, 50002, 50003, 50000].map(remotePort => classify({ remoteAddress: '127.0.0.1', remotePort, localPort: 8083 })));
  assert.deepEqual(results, ['other', 'other', 'other', 'other', 'other']);
  assert.equal(classify.status().webkit_networking_count, 3, 'the Mac\'s own WebKit process is not counted');
  assert.equal(classify.status().connections.other, 5);
});
