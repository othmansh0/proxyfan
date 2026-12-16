// Tool-layer follow-ups: routing claims after a half-finished restore, the
// leftover PAC URL in diagnose_ios_capture, cancel in Xcode Preview certificate
// setup, purge_capture_session scope and IP-literal passthrough flows.
// networksetup and simctl are injected fakes, HOME is a temporary directory, the
// CA path is absent where host trust would be read, and node --test provides a
// per-process temporary state home.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine, ensureCA } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState, readState, patchState } from '../src/lib/state.mjs';
import { setSimulatorCommandRunnerForTests } from '../src/lib/sim.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const a = { client_id: 'w12-a', task_id: 'one' }, b = { client_id: 'w12-b', task_id: 'two' };
const XCODE = '/Applications/Xcode.app/Contents/Developer';
const IOS = 'com.apple.CoreSimulator.SimRuntime.iOS-26-0';
const PHONE = 'AAAAAAAA-0000-0000-0000-000000000001';
const PHONE2 = 'AAAAAAAA-0000-0000-0000-000000000002';

// Anything not faked must never reach a real Simulator.
const refuse = async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); };
setSimulatorCommandRunnerForTests(refuse);

async function tempHome(t) {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-w12-home-'));
  const previous = process.env.HOME;
  process.env.HOME = home;
  t.after(() => { process.env.HOME = previous; });
  return home;
}

function fakeNetwork() {
  const actual = { enabled: false, url: '' }, mutations = [], fail = { state: false };
  const run = async (_file, [cmd, _service, value]) => {
    if (cmd === '-getautoproxyurl') return { stdout: `URL: ${actual.url}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (cmd === '-getwebproxy' || cmd === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    mutations.push([cmd, value]);
    if (cmd === '-setautoproxystate' && fail.state) { fail.state = false; throw new Error('networksetup was killed'); }
    if (cmd === '-setautoproxyurl') { rejectEmptyPacUrl(cmd, value); actual.url = value; }
    if (cmd === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  };
  return { run, actual, mutations, fail };
}

async function routingFixture(t) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  const net = fakeNetwork();
  const engine = new ProxyEngine(); engine.port = 8123; engine.isRunning = () => true;
  engine.caCertPath = path.join(STATE_DIR, 'absent-ca', 'cert.pem');
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, mode: 'daemon', run: net.run, select: async () => 'Fake', pacPort: 0,
    setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => false },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }) });
  t.after(async () => { tools[INTERNAL_ROUTING_CONTROL].stop(); await pac.stop(); });
  return { tools, net, engine };
}

// Item 1
test('set_proxy_routing finishes a restore that stopped between its two commands, with no claims left', async t => {
  const { tools, net } = await routingFixture(t);
  await tools.set_proxy_routing({ domains: ['a.test'] }, a);
  net.fail.state = true;
  await tools.clear_proxy_routing({}, a).catch(() => {});
  const stuck = await readState();
  assert.equal(stuck.routing_active, true); assert.equal(stuck.routing_phase, 'restoring');
  // With no prior URL only the flag command runs: macOS refuses an empty URL.
  assert.deepEqual(net.actual, { enabled: true, url: stuck.pac_url }, 'our URL with our enabled flag');
  assert.equal(net.mutations.some(([cmd, value]) => cmd === '-setautoproxyurl' && !value), false, 'no empty URL was sent');
  const routed = await tools.set_proxy_routing({ domains: ['b.test'] }, b);
  assert.deepEqual(routed.claim.domains, ['b.test']);
  const state = await readState();
  assert.equal(state.routing_phase, 'active');
  // The finished restore left our URL with the flag off; it is recorded as found and written back.
  assert.deepEqual(state.prior_auto_proxy, { enabled: false, url: stuck.pac_url });
  assert.deepEqual(net.actual, { enabled: true, url: state.pac_url });
});

for (const [label, leftover] of [['completed without its state write', false], ['completed, macOS kept our URL', true]]) {
  test(`set_proxy_routing finishes a restore ${label} while a claim exists`, async t => {
    const { tools, net } = await routingFixture(t);
    await tools.set_proxy_routing({ domains: ['a.test'] }, a);
    const { pac_url } = await readState();
    // Both restore commands ran; the daemon died before writing the state.
    await patchState({ routing_phase: 'restoring' });
    Object.assign(net.actual, { enabled: false, url: leftover ? pac_url : '' });
    const routed = await tools.set_proxy_routing({ domains: ['b.test'] }, b);
    assert.deepEqual(routed.claim.domains, ['b.test']);
    const state = await readState();
    assert.equal(state.routing_phase, 'active');
    assert.deepEqual(state.prior_auto_proxy, { enabled: false, url: leftover ? pac_url : '' });
    assert.equal(net.actual.enabled, true);
  });
}

test('set_proxy_routing still reports a real external change during a restore as ROUTING_CONFLICT', async t => {
  const { tools, net } = await routingFixture(t);
  await tools.set_proxy_routing({ domains: ['a.test'] }, a);
  await patchState({ routing_phase: 'restoring' });
  Object.assign(net.actual, { enabled: true, url: 'https://vpn.test/pac' });
  const before = net.mutations.length;
  await assert.rejects(tools.set_proxy_routing({ domains: ['b.test'] }, b), { code: 'ROUTING_CONFLICT' });
  assert.equal(net.mutations.length, before, 'nothing was changed');
  assert.deepEqual(net.actual, { enabled: true, url: 'https://vpn.test/pac' });
  const state = await readState();
  assert.equal(state.routing_active, true); assert.equal(state.routing_phase, 'restoring');
});

// Item 2
test('diagnose_ios_capture explains our inactive leftover PAC URL as info', async t => {
  await tempHome(t);
  const { tools, net } = await routingFixture(t);
  await tools.set_proxy_routing({ domains: ['a.test'] }, a);
  await tools.clear_proxy_routing({}, a);
  const state = await readState();
  assert.equal(state.routing_active, false);
  // macOS kept the last PAC URL after the flag was switched off.
  Object.assign(net.actual, { enabled: false, url: state.pac_url });
  const report = await tools.diagnose_ios_capture({});
  const item = report.findings.find(f => f.code === 'PAC_URL_LEFTOVER');
  assert.ok(item);
  assert.equal(item.severity, 'info');
  assert.equal(item.message, 'macOS keeps the last PAC URL after it is switched off. It is inactive; nothing to fix.');
  assert.equal(report.findings.some(f => f.code === 'ROUTING_CHANGED_EXTERNALLY'), false);
  assert.equal(report.checks.routing_matches_system, false);
  // Someone else's URL, or our URL switched on, is not our leftover.
  Object.assign(net.actual, { enabled: false, url: 'https://vpn.test/pac' });
  assert.equal((await tools.diagnose_ios_capture({})).findings.some(f => f.code === 'PAC_URL_LEFTOVER'), false);
  Object.assign(net.actual, { enabled: true, url: state.pac_url });
  assert.equal((await tools.diagnose_ios_capture({})).findings.some(f => f.code === 'PAC_URL_LEFTOVER'), false);
});

// Item 3
function fakeXcode(t, devices, { keychain = async () => {} } = {}) {
  const calls = [];
  const verbOf = args => { const s = args.slice(args.indexOf('simctl') + 1); return s[0] === '--set' ? s.slice(2) : s; };
  setSimulatorCommandRunnerForTests(async (file, args) => {
    calls.push({ file, args });
    if (file === '/usr/bin/xcode-select') return { stdout: `${XCODE}\n` };
    if (file === '/usr/bin/xcodebuild') return { stdout: 'Xcode 26.0\nBuild version 17A1\n' };
    if (file !== '/usr/bin/xcrun') return refuse(file, args);
    if (args[0] === '--find') return { stdout: '/fake/simctl\n' };
    const [verb, ...rest] = verbOf(args);
    if (verb === 'help') return { stdout: 'add-root-cert add-cert reset\n', stderr: '' };
    if (verb === 'list') return { stdout: JSON.stringify({ devices: { [IOS]: devices.map(d => ({ isAvailable: true, ...d })) } }) };
    if (verb === 'keychain') { await keychain(rest[0]); return { stdout: '' }; }
    if (['bootstatus', 'shutdown', 'terminate', 'launch'].includes(verb)) return { stdout: '' };
    return refuse(file, args);
  });
  t.after(() => setSimulatorCommandRunnerForTests(refuse));
  return { keychainUdids: () => calls.filter(c => verbOf(c.args)[0] === 'keychain').map(c => verbOf(c.args)[1]) };
}

test('setup_xcode_preview_certificate stops before the next device when cancelled and lists what was done', async t => {
  const home = await tempHome(t);
  const previews = path.join(home, 'previews');
  await fs.mkdir(previews);
  await ensureCA();
  const controller = new AbortController();
  const fake = fakeXcode(t, [{ udid: PHONE, name: 'Preview A', state: 'Booted' }, { udid: PHONE2, name: 'Preview B', state: 'Booted' }],
    { keychain: async () => controller.abort(Object.assign(new Error('RPC client disconnected.'), { code: 'REQUEST_CANCELLED' })) });
  const tools = makeTools({ engine: new ProxyEngine(), pacServer: new PacServer(), mode: 'daemon', run: fakeNetwork().run,
    select: async () => 'Fake', pacPort: 0, setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => false } });
  t.after(() => tools[INTERNAL_ROUTING_CONTROL]?.stop());
  await assert.rejects(tools.setup_xcode_preview_certificate({ preview_device_set: previews, device_ids: [PHONE, PHONE2], restart_apps: false },
    { ...a, signal: controller.signal }), error => {
    assert.equal(error.code, 'REQUEST_CANCELLED');
    assert.deepEqual(error.details.results.map(r => [r.udid, r.status]), [[PHONE, 'trusted_root_imported'], [PHONE2, 'cancelled']]);
    return true;
  });
  assert.deepEqual(fake.keychainUdids(), [PHONE], 'the second device was not touched');
});

// Item 4
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'w12-owner', task_id: 'task-o' };
const joiner = { client_id: 'w12-joiner', task_id: 'task-j' };
const request = (id, host = 'api.example') => ({ method: 'GET', url: `https://${host}/${id}`, hostname: host });

async function evidenceFixture(t, sessionId, flows = []) {
  const engine = new ProxyEngine({ sessionId });
  await engine.sessionStore.createSession({ id: engine.sessionId });
  t.after(() => engine.sessionStore.close());
  for (const flow of flows) {
    const result = await engine.sessionStore.appendFlow({ sessionId: engine.sessionId, flow: { request: request(flow.id), ...flow } });
    engine.flows.set(flow.id, result.flow); engine.flowOrder.push(flow.id);
  }
  return { engine, tools: makeTools({ engine, pacServer: new PacServer() }) };
}

const appFlows = [
  { id: 'joiner-own', owner_client: joiner.client_id, owner_task: joiner.task_id, attribution: 'claim' },
  { id: 'owner-app', owner_client: owner.client_id, owner_task: owner.task_id, device_udid: UDID, attribution: 'app' },
  { id: 'shared-app', owner_client: null, owner_task: null, device_udid: UDID, attribution: 'app' },
];

test('a default-scope purge_capture_session keeps joined and shared app flows', async t => {
  const f = await evidenceFixture(t, 'w12-purge', appFlows);
  await f.engine.sessionStore.recordAppCaptureParticipant({ client_id: joiner.client_id,
    owner_client: owner.client_id, owner_task: owner.task_id, device_udid: UDID });
  const purged = await f.tools.purge_capture_session({ before_sequence: 100 }, joiner);
  assert.equal(purged.removed_count, 1);
  assert.equal(purged.kept_other_clients_count, 2);
  assert.deepEqual((await f.tools.get_flows({ scope: 'all' }, joiner)).flows.map(x => x.id).sort(), ['owner-app', 'shared-app']);
  await assert.rejects(f.tools.purge_capture_session({ before_sequence: 100, scope: 'all' }, joiner), { code: 'CONFIRM_SHARED_REQUIRED' });
  const all = await f.tools.purge_capture_session({ before_sequence: 100, scope: 'all', confirm_shared: true }, joiner);
  assert.equal(all.removed_count, 2);
});

// Item 5
const passthrough = { id: 'ip-literal', owner_client: a.client_id, owner_task: a.task_id, attribution: 'claim',
  tls: 'passthrough', reason: 'ip_literal_unsupported',
  request: { method: 'CONNECT', url: 'https://10.0.0.5', protocol: 'https', http_version: null, hostname: '10.0.0.5', path: null, headers: {}, body_size: 0 },
  response: null };
const cursorSequence = cursor => JSON.parse(Buffer.from(cursor, 'base64url').toString()).q;

test('get_flows and filter_flows show tls and reason for an IP-literal passthrough flow', async t => {
  const f = await evidenceFixture(t, 'w12-ip-flows', [passthrough]);
  for (const result of [await f.tools.get_flows({}, a), await f.tools.get_flows({ session_id: 'w12-ip-flows' }, a),
    await f.tools.filter_flows({ conditions: [{ field: 'host', operator: 'equals', value: '10.0.0.5' }] }, a)]) {
    assert.equal(result.flows.length, 1);
    assert.equal(result.flows[0].tls, 'passthrough');
    assert.equal(result.flows[0].reason, 'ip_literal_unsupported');
  }
  const intercepted = await evidenceFixture(t, 'w12-ip-normal', [{ id: 'normal', owner_client: a.client_id, attribution: 'claim' }]);
  const [summary] = (await intercepted.tools.get_flows({}, a)).flows;
  assert.equal('tls' in summary || 'reason' in summary, false, 'other flows are unchanged');
});

test('wait_for_flow with a status filter does not wait on a passthrough flow for a response', async t => {
  const f = await evidenceFixture(t, 'w12-ip-wait', [passthrough]);
  const { sequence } = await f.engine.sessionStore.getFlow({ sessionId: 'w12-ip-wait', flowId: 'ip-literal' });
  const result = await f.tools.wait_for_flow({ include_existing: true, status_min: 200, timeout_ms: 0 }, a);
  assert.equal(result.matched, false);
  assert.ok(cursorSequence(result.next_cursor) >= sequence, 'the cursor moves past the finished passthrough flow');
  // Without a status filter it matches like any finished flow.
  const any = await f.tools.wait_for_flow({ include_existing: true, host_regex: '^10\\.0\\.0\\.5$', timeout_ms: 0 }, a);
  assert.equal(any.matched, true); assert.equal(any.flow.tls, 'passthrough');
});

test('assert_capture does not count a passthrough flow as a failure', async t => {
  const f = await evidenceFixture(t, 'w12-ip-assert', [passthrough,
    { id: 'ok', owner_client: a.client_id, attribution: 'claim', response: { statusCode: 200, headers: {}, body_size: 2 } }]);
  const result = await f.tools.assert_capture({ assertions: { max_failures: 0, max_error_rate: 0 } }, a);
  assert.equal(result.assertions.passed, true, JSON.stringify(result.assertions.failed));
  assert.equal(result.analysis.failure_count, 0);
  assert.equal(result.analysis.passthrough_count, 1);
});
