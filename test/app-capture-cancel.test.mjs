// Cancellation of long Simulator tools and the per-caller recent_operations
// record. Real tools, gateway and engine; networksetup, simctl, Simulator ops
// and timers are injected fakes. State lives in the per-process temp home.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine, ensureCA } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState, readState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { MCP_TOOLS, successToolResult } from '../src/lib/mcp-contract.mjs';
import { setSimulatorCommandRunnerForTests, setupSimulatorCertificates } from '../src/lib/sim.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const PHONE = 'AAAAAAAA-0000-0000-0000-000000000001';
const PHONE2 = 'AAAAAAAA-0000-0000-0000-000000000002';
const XCODE = '/Applications/Xcode.app/Contents/Developer';
const owner = { client_id: 'client-owner', task_id: 'task-a' };
const peer = { client_id: 'client-peer', task_id: 'task-b' };

// Anything not faked must never reach a real Simulator.
const refuse = async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); };
setSimulatorCommandRunnerForTests(refuse);

const cancelled = () => Object.assign(new Error('RPC client disconnected.'), { code: 'REQUEST_CANCELLED', retryable: true });

function fakeNetworksetup() {
  const actual = { enabled: false, url: '' }, mutations = [];
  const run = async (_file, [command, _service, value]) => {
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    mutations.push(command);
    if (command === '-setautoproxyurl') { rejectEmptyPacUrl(command, value); actual.url = value; }
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  };
  return { run, actual, mutations };
}

function fakeXcode({ devices, keychain = async () => {} }) {
  const calls = [];
  const runner = async (file, args) => {
    calls.push({ file, args });
    if (file === '/usr/bin/xcode-select') return { stdout: `${XCODE}\n` };
    if (file === '/usr/bin/xcodebuild') return { stdout: 'Xcode 26.0\nBuild version 17A1\n' };
    if (file !== '/usr/bin/xcrun') return refuse(file, args);
    if (args[0] === '--find') return { stdout: '/fake/simctl\n' };
    const [verb, ...rest] = args.slice(1);
    if (verb === 'help') return { stdout: 'add-root-cert add-cert reset\n', stderr: '' };
    if (verb === 'list') {
      const ios = devices.map(device => ({ isAvailable: true, ...device }));
      return { stdout: JSON.stringify({ devices: { 'com.apple.CoreSimulator.SimRuntime.iOS-26-0': ios } }) };
    }
    if (verb === 'keychain') { await keychain(rest[0]); return { stdout: '' }; }
    if (['bootstatus', 'shutdown', 'terminate', 'launch'].includes(verb)) return { stdout: '' };
    if (verb === 'spawn') return { stdout: '' };
    return refuse(file, args);
  };
  return { runner, keychainUdids: () => calls.filter(c => c.args[1] === 'keychain').map(c => c.args[2]) };
}

function appOps(hooks = {}) {
  return {
    resolveApplication: async ({ bundle_id }) => { await hooks.resolve?.(); return { device: { udid: UDID, name: 'Fake iPhone' }, developerDir: '/fake', appPath: '/fake/Selected.app', bundle_id }; },
    trustDevices: async () => { await hooks.trust?.(); return { ok: true, trusted: [{ udid: UDID, name: 'Fake iPhone' }], failed: [], results: [] }; },
    verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
    restartApp: async () => ({ restarted: [], failed: [] }),
    createClassifier: () => Object.assign(async () => 'selected', { status: () => ({ coverage: 'observed' }) }),
  };
}

async function fixture(t, ops = appOps()) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  await fs.rm(path.join(STATE_DIR, 'leases.json'), { force: true });
  const network = fakeNetworksetup();
  const engine = new ProxyEngine();
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, mode: 'daemon', run: network.run, select: async () => 'Fake', pacPort: 0,
    setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => true, list: () => [] },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: ops });
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    await pac.stop();
  });
  return { tools, engine, pac, net: network };
}

const startArgs = { udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 };

// Item 1
test('start_app_capture cancelled before the point of no return changes nothing', async t => {
  const controller = new AbortController();
  const f = await fixture(t, appOps({ resolve: () => controller.abort(cancelled()) }));
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await assert.rejects(f.tools.start_app_capture(startArgs, { ...owner, signal: controller.signal }),
    error => error.code === 'REQUEST_CANCELLED');
  assert.deepEqual(f.net.mutations, [], 'no networksetup mutation');
  assert.equal(f.engine.appRoute, null);
  const status = await f.tools.get_proxy_status({}, owner);
  assert.equal(status.app_gateway, null);
  assert.equal(status.capture_scope.mode, 'domains');
  assert.equal((await readState()).capture_scope ?? null, null);
  // No owner was recorded: a peer may start its own capture without force.
  const peerStart = await f.tools.start_app_capture(startArgs, peer);
  assert.equal(peerStart.status, 'capturing_app');
  assert.equal(peerStart.reused, undefined);
});

test('start_app_capture cancelled after the point of no return completes and is recorded', async t => {
  const controller = new AbortController();
  const f = await fixture(t, appOps({ trust: () => controller.abort(cancelled()) }));
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  const started = await f.tools.start_app_capture(startArgs, { ...owner, signal: controller.signal });
  assert.equal(started.status, 'capturing_app');
  assert.equal(f.net.actual.enabled, true, 'the Mac PAC was switched');
  const status = await f.tools.get_proxy_status({}, owner);
  const record = status.recent_operations.findLast(op => op.tool === 'start_app_capture');
  assert.equal(record.ok, true);
  assert.equal(record.error_code, null);
  assert.ok(Date.parse(record.started_at) <= Date.parse(record.finished_at));
});

// Item 3
test('recent_operations keeps the last 8 long serial results per caller, shown only to that caller', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await assert.rejects(f.tools.restart_sim_apps({}, owner));
  for (let i = 0; i < 8; i++) await f.tools.set_proxy_routing({ domains: [`d${i}.test`] }, owner);
  await f.tools.get_flows({}, owner); // reads are not recorded
  const mine = (await f.tools.get_proxy_status({}, owner)).recent_operations;
  assert.equal(mine.length, 8);
  assert.ok(mine.every(op => op.tool === 'set_proxy_routing' && op.ok === true && typeof op.summary === 'string'));
  assert.deepEqual(Object.keys(mine[0]).sort(), ['error_code', 'finished_at', 'ok', 'started_at', 'summary', 'tool']);
  assert.deepEqual((await f.tools.get_proxy_status({}, peer)).recent_operations, []);

  await assert.rejects(f.tools.restart_sim_apps({}, peer));
  const peerOps = (await f.tools.get_proxy_status({}, peer)).recent_operations;
  assert.equal(peerOps.length, 1);
  assert.equal(peerOps[0].tool, 'restart_sim_apps');
  assert.equal(peerOps[0].ok, false);
  assert.equal(typeof peerOps[0].error_code, 'string');
  const statusTool = MCP_TOOLS.find(tool => tool.name === 'get_proxy_status');
  const status = await f.tools.get_proxy_status({}, peer);
  assert.equal(statusTool.outputSchema.safeParse(successToolResult('get_proxy_status', {}, status).structuredContent).success, true);
});

// Item 2
test('certificate setup honours cancel between devices, never inside one', async t => {
  const { certPath } = await ensureCA();
  const controller = new AbortController();
  const fake = fakeXcode({ devices: [{ udid: PHONE, name: 'iPhone A', state: 'Booted' }, { udid: PHONE2, name: 'iPhone B', state: 'Booted' }],
    keychain: async () => controller.abort(cancelled()) });
  setSimulatorCommandRunnerForTests(fake.runner);
  t.after(() => setSimulatorCommandRunnerForTests(refuse));
  await assert.rejects(setupSimulatorCertificates({ cert_path: certPath, device_ids: [PHONE, PHONE2], signal: controller.signal }), error => {
    assert.equal(error.code, 'REQUEST_CANCELLED');
    assert.deepEqual(error.details.results.map(r => [r.udid, r.status]), [[PHONE, 'trusted_root_imported'], [PHONE2, 'cancelled']]);
    return true;
  });
  assert.deepEqual(fake.keychainUdids(), [PHONE], 'the second device was not touched');
});

test('setup_simulator_certificate forwards the cancel signal', async t => {
  await ensureCA();
  const controller = new AbortController();
  const fake = fakeXcode({ devices: [{ udid: PHONE, name: 'iPhone A', state: 'Booted' }, { udid: PHONE2, name: 'iPhone B', state: 'Booted' }],
    keychain: async () => controller.abort(cancelled()) });
  setSimulatorCommandRunnerForTests(fake.runner);
  t.after(() => setSimulatorCommandRunnerForTests(refuse));
  const f = await fixture(t);
  await assert.rejects(f.tools.setup_simulator_certificate({ device_ids: [PHONE, PHONE2], restart_apps: false }, { ...owner, signal: controller.signal }),
    error => error.code === 'REQUEST_CANCELLED');
  assert.deepEqual(fake.keychainUdids(), [PHONE]);
  const record = (await f.tools.get_proxy_status({}, owner)).recent_operations.at(-1);
  assert.equal(record.tool, 'setup_simulator_certificate');
  assert.equal(record.error_code, 'REQUEST_CANCELLED');
});
