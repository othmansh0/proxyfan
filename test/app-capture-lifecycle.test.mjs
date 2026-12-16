// App-capture lifecycle: expiry, stop_app_capture, peer guards, setup wizard,
// configured ports, lease status and daemon shutdown ordering. Real tools,
// gateway and engine; networksetup, Simulator ops and timers are injected
// fakes. Runs in the per-process temporary state directory node --test provides.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer, LEASE_CHECK_MS } from '../src/lib/pac.mjs';
import { clearState, readState, patchState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { MCP_TOOLS, successToolResult } from '../src/lib/mcp-contract.mjs';
import { LEASE_PROTECTED_TOOLS } from '../src/lib/capture-lease.mjs';
import { runCaptureSetup } from '../src/lib/setup.mjs';
import { gettingStarted, searchHelp, setupWorkflows } from '../src/lib/guidance.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'client-owner', task_id: 'task-a' };
// macOS cannot clear a PAC URL: a restore with no earlier URL switches the
// flag off and leaves our inactive PAC URL.
const assertRestoredOff = actual => {
  assert.equal(actual.enabled, false);
  assert.match(actual.url, /^http:\/\/127\.0\.0\.1:\d+\/proxy\.pac$/);
};
const peer = { client_id: 'client-peer', task_id: 'task-b' };

function fakeNetworksetup() {
  const actual = { enabled: false, url: '' };
  const run = async (_file, [command, _service, value]) => {
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    if (command === '-setautoproxyurl') { rejectEmptyPacUrl(command, value); actual.url = value; }
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  };
  return { run, actual };
}

const appOps = {
  resolveApplication: async ({ udid, bundle_id }) => {
    assert.ok(udid === UDID || udid === undefined); // omitted udid resolves to the booted Simulator
    return { device: { udid: UDID, name: 'Fake iPhone' }, developerDir: '/fake', appPath: '/fake/Selected.app', bundle_id };
  },
  trustDevices: async () => ({ ok: true, trusted: [{ udid: UDID, name: 'Fake iPhone' }], failed: [], results: [] }),
  verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
  restartApp: async () => ({ restarted: [], failed: [] }),
  createClassifier: () => Object.assign(async () => 'selected', { status: () => ({ coverage: 'observed' }) }),
};

const freePort = () => new Promise((resolve, reject) => {
  const server = net.createServer();
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
});

async function fixture(t, { alive = new Set([owner.client_id, peer.client_id]), ...options } = {}) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  await fs.rm(path.join(STATE_DIR, 'leases.json'), { force: true });
  let clock = Date.now(), seq = 0;
  // Fake timers fire in due order when the clock advances; cleared ones never fire.
  const timers = new Map(), armed = [];
  const network = fakeNetworksetup();
  const engine = new ProxyEngine();
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, mode: 'daemon', run: network.run, select: async () => 'Fake', pacPort: 0,
    now: () => clock, setTimer: (fn, ms = 0) => { timers.set(++seq, { fn, at: clock + ms }); armed.push({ fn, ms }); return seq; },
    clearTimer: id => { timers.delete(id); },
    clientRegistry: { isAlive: id => alive.has(id), list: () => [] },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: appOps, ...options });
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    await pac.stop();
  });
  // Expiry is queued behind the serialized tools; a queued no-op waits for it.
  const drain = () => tools.stop_sim_watcher({}, owner);
  return { tools, engine, pac, net: network, alive, timers, armed, drain,
    // Moves the wall clock without firing anything (the Mac was asleep).
    jump: ms => { clock += ms; },
    advance: async ms => {
      clock += ms;
      for (const [id, timer] of [...timers].sort((a, b) => a[1].at - b[1].at)) {
        if (timer.at <= clock && timers.has(id)) { timers.delete(id); await timer.fn(); }
      }
      await drain();
    } };
}

const start = (f, args = {}, context = owner) => f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0, ...args }, context);
const isAppPac = (body, port) => body.includes('shExpMatch(host, "*")') && body.includes(`PROXY 127.0.0.1:${port}; DIRECT`);

// Item 1
test('app capture expiry ends the whole capture and re-arms the caller\'s claims', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await f.tools.set_proxy_routing({ domains: ['own.test'], duration_seconds: 7200 }, owner);
  const started = await start(f, { duration_seconds: 60 });
  assert.ok(isAppPac(f.pac.body, started.port));
  assert.equal(f.pac.leaseTimer, null, 'pac.mjs does not arm a second, PAC-only lease');
  assert.ok((await readState()).routing_expires_at, 'guardian mode still sees the deadline');

  await f.advance(60_001);
  assert.equal(f.engine.appRoute, null);
  const status = await f.tools.get_proxy_status({}, owner);
  assert.equal(status.app_gateway, null);
  assert.equal(status.capture_scope.mode, 'domains');
  assert.equal(f.engine.isRunning(), true, 'the shared proxy keeps running');
  assert.ok(f.pac.body.includes('own.test'), 'the caller\'s claim is routed again');
  assert.equal(f.net.actual.enabled, true);
  const peerRouting = await f.tools.set_proxy_routing({ domains: ['peer.test'] }, peer);
  assert.equal(peerRouting.status, 'routing_on');
});

test('a superseded expiry timer is a no-op; extending the duration re-arms it', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 60 });
  const first = f.armed.findLast(timer => timer.ms === LEASE_CHECK_MS);
  assert.ok(first, 'expiry armed through the sleep-aware lease timer');
  await start(f, { duration_seconds: 600 });
  f.jump(60_001);
  await first.fn(); // a stale timer that fires anyway, past its old deadline
  await f.drain();
  f.jump(-60_001);
  assert.ok(f.engine.appRoute, 'stale expiry did not stop the renewed capture');
  await f.advance(60_001);
  assert.ok(f.engine.appRoute, 'the original deadline no longer applies');
  await f.advance(540_000);
  assert.equal(f.engine.appRoute, null, 'the extended deadline ends it');
  assertRestoredOff(f.net.actual);
});

test('stopping app capture clears its expiry so a later capture is not cut short', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 60 });
  await f.tools.stop_app_capture({}, owner);
  await start(f, { duration_seconds: 3600 });
  await f.advance(60_001);
  assert.ok(f.engine.appRoute, 'the earlier capture\'s timer did not end the new capture');
});

// Item 2
test('stop_app_capture ends app capture but keeps an attached daemon proxy running', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  const enginePort = f.engine.port;
  await start(f);
  const stopped = await f.tools.stop_app_capture({}, owner);
  assert.equal(stopped.status, 'app_capture_stopped');
  assert.equal(stopped.proxy_running, true);
  assert.equal(f.engine.isRunning(), true);
  assert.equal(f.engine.port, enginePort);
  assert.equal(f.engine.appRoute, null);
  assertRestoredOff(f.net.actual);
  const again = await f.tools.stop_app_capture({}, owner);
  assert.equal(again.status, 'not_active');
  assert.equal((await f.tools.set_proxy_routing({ domains: ['peer.test'] }, peer)).status, 'routing_on');
  const schema = MCP_TOOLS.find(tool => tool.name === 'stop_app_capture').outputSchema;
  assert.equal(schema.safeParse(successToolResult('stop_app_capture', {}, stopped).structuredContent).success, true);
  assert.ok(LEASE_PROTECTED_TOOLS.has('stop_app_capture'));
});

test('stop_app_capture also stops an engine that start_app_capture started', async t => {
  const f = await fixture(t);
  await start(f);
  assert.equal(f.engine.isRunning(), true);
  const stopped = await f.tools.stop_app_capture({}, owner);
  assert.equal(stopped.status, 'app_capture_stopped');
  assert.equal(stopped.proxy_running, false);
  assert.equal(f.engine.isRunning(), false);
});

test('finish_capture_task ends the app capture its task started unless others use it or resources are kept', async t => {
  for (const variant of ['alone', 'peer-joined', 'keep']) {
    const f = await fixture(t);
    await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
    const lease = await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
    await start(f);
    if (variant === 'peer-joined') await start(f, {}, peer);
    const finished = await f.tools.finish_capture_task({ capture_lease_id: lease.capture_lease_id,
      ...(variant === 'keep' ? { keep_resources: true } : {}) }, owner);
    assert.equal(finished.app_capture_stopped, variant === 'alone', variant);
    assert.equal(f.engine.appRoute === null, variant === 'alone', variant);
    assert.equal(f.engine.isRunning(), true, variant);
    await f.tools.stop_proxy({ force: true }, owner);
  }
});

// Item 3
test('another live agent cannot end someone\'s app capture without force', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f);
  for (const name of ['stop_proxy', 'stop_app_capture', 'toggle_recording']) {
    await assert.rejects(f.tools[name]({}, peer), { code: 'OTHER_CLIENTS_ACTIVE' }, name);
  }
  assert.ok(f.engine.appRoute, 'capture still running');
  assert.equal(f.engine.recording, true);
  // A participant passes.
  await start(f, {}, peer);
  await f.tools.toggle_recording({ enabled: true }, peer);
  assert.equal((await f.tools.stop_app_capture({}, peer)).status, 'app_capture_stopped');
});

test('force, a dead owner, or the owner itself may end the app capture', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f);
  assert.equal((await f.tools.stop_app_capture({ force: true }, peer)).status, 'app_capture_stopped');
  await start(f);
  f.alive.delete(owner.client_id);
  assert.equal((await f.tools.stop_app_capture({}, peer)).status, 'app_capture_stopped');
  f.alive.add(owner.client_id);
  await start(f);
  assert.equal((await f.tools.stop_app_capture({}, owner)).status, 'app_capture_stopped');
});

// Item 4
test('the setup wizard attaches app capture to the running proxy and leaves failed-start cleanup to start_app_capture', async () => {
  const calls = [];
  const answers = ['', '', '', '', 'y'];
  const call = async (tool, args) => {
    calls.push(tool);
    if (tool === 'list_simulator_apps') return args.udid
      ? { applications: [{ name: 'Demo', bundle_id: 'com.example.demo' }] } : { devices: [{ name: 'iPhone', udid: 'sim-1' }] };
    if (tool === 'get_proxy_status') return { running: true, port: 8080 };
    if (tool === 'start_app_capture') throw new Error('launch failed');
    return {};
  };
  await assert.rejects(runCaptureSetup({ ask: async () => answers.shift(), write: () => {}, call }), /launch failed/);
  assert.deepEqual(calls, ['list_simulator_apps', 'list_simulator_apps', 'get_proxy_status', 'start_app_capture']);
});

test('a stopped daemon engine restarts on its configured port for app capture', async t => {
  const f = await fixture(t);
  const port = await freePort();
  await patchState({ daemon_proxy_port: port });
  await start(f);
  assert.equal(f.engine.port, port);
});

// Item 5
test('app capture uses the daemon\'s configured PAC port and network service', async t => {
  const pacPort = await freePort();
  const services = [];
  const f = await fixture(t, { pacPort, networkService: 'Configured Service', select: async service => { services.push(service); return 'Fake'; } });
  await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0 }, owner);
  assert.equal(f.pac.port, pacPort);
  assert.ok(services.includes('Configured Service'));
});

// Item 6
test('get_proxy_status reports the caller\'s own task lease', async t => {
  const f = await fixture(t);
  await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
  const status = await f.tools.get_proxy_status({}, owner);
  assert.equal(status.capture_lease.active, true);
  assert.equal(status.capture_lease.task_id, owner.task_id);
  const started = gettingStarted({ task_id: owner.task_id }, status);
  assert.equal(started.next_calls.some(call => call.tool === 'acquire_capture_lease'), false);
});

// Item 7: the daemon cleanup closure, with injected dependencies.
async function cleanupFixture({ reapply = true, recheckFails = false } = {}) {
  const source = await fs.readFile(new URL('../src/server.mjs', import.meta.url), 'utf8');
  const body = source.slice(source.indexOf('  const cleanup = async ('), source.indexOf('  const shutdown = installShutdownHandlers', source.indexOf('async function runDaemon')));
  const events = [], state = { routing_active: true };
  let restores = 0;
  const internal = Symbol();
  const deps = {
    presenceTimer: undefined,
    stopLogMaintenance() {}, startupSettled: Promise.resolve(),
    // A queued start_app_capture applies the app PAC while the control queue drains.
    ctrl: { stop: async () => { events.push('control'); if (reapply) state.routing_active = true; } },
    tools: { stop_operator_ui: async () => {}, [internal]: {
      stop_proxy: async (_args, options = {}) => {
        if (options.routingOnly) {
          events.push('routing'); restores++;
          if (recheckFails && restores > 1) throw new Error('restore failed');
          state.routing_active = false; return {};
        }
        events.push('drain'); return {};
      },
    } },
    INTERNAL_ROUTING_CONTROL: Symbol(), recordRoutingSuspension: async () => {},
    INTERNAL_CAPTURE_CONTROL: internal, engine: { sessionId: 'active' },
    clearPidFile: async () => {}, readState: async () => state,
    clearState: async () => { events.push('clear'); }, patchState: async patch => Object.assign(state, patch),
    stopObservability: async () => {}, releaseRuntime: async () => {},
    logLine: () => {}, errorFields: e => ({ message: e.message }),
    readEnvironment: () => undefined, defaultDrainMs: () => 8000,
  };
  const cleanup = new Function(...Object.keys(deps), `${body}; return cleanup;`)(...Object.values(deps));
  return { cleanup, events, state };
}

test('shutdown restores routing again after the control queue drains, before clearing state', async () => {
  const f = await cleanupFixture();
  await f.cleanup();
  assert.deepEqual(f.events, ['routing', 'control', 'routing', 'drain', 'clear']);
  assert.equal(f.state.routing_active, false);
});

test('shutdown keeps the recovery record when the second restore fails', async () => {
  const f = await cleanupFixture({ recheckFails: true });
  await f.cleanup();
  assert.equal(f.events.includes('clear'), false);
  assert.equal(f.state.routing_active, true);
  const quiet = await cleanupFixture({ reapply: false });
  await quiet.cleanup();
  assert.deepEqual(quiet.events, ['routing', 'control', 'drain', 'clear']);
});

// Item 8
test('guidance leads iOS work with app capture and ends it with stop_app_capture', async () => {
  const ios = setupWorkflows().workflows.find(workflow => workflow.id === 'ios-simulator');
  assert.deepEqual(ios.tools, ['list_simulator_apps', 'start_app_capture', 'wait_for_flow', 'diagnose_ios_capture', 'stop_app_capture']);
  assert.ok(ios.alternative.tools.includes('set_proxy_routing'));
  const doc = searchHelp('ios simulator', 20).results.find(entry => entry.id === 'ios').text;
  const order = ['list_simulator_apps', 'start_app_capture', 'wait_for_flow', 'diagnose_ios_capture', 'stop_app_capture', 'set_proxy_routing'].map(name => doc.indexOf(name));
  assert.ok(order.every((index, i) => index >= 0 && (i === 0 || index > order[i - 1])), doc);
  const status = { running: true, recording: true, app_gateway: {}, capture_scope: { mode: 'app', bundle_id: 'com.other', device_id: UDID } };
  const other = gettingStarted({ bundle_id: 'com.example.app', udid: UDID }, status).next_actions[0];
  assert.match(other, /stop_app_capture before capturing a different app/);
  const server = await fs.readFile(new URL('../src/server.mjs', import.meta.url), 'utf8');
  const setup = server.slice(server.indexOf('async function runSetup'), server.indexOf('async function main'));
  assert.match(setup, /npx --yes proxyfan@latest init/);
});

test('repeated start for the same target stays a reuse after expiry restarts nothing', async t => {
  // Guards the expiry path against leaving a stale scope that would make the
  // next start_app_capture look like a reuse of a dead gateway.
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 30 });
  await f.advance(30_001);
  const again = await start(f);
  assert.equal(again.reused, undefined);
  assert.equal(again.status, 'capturing_app');
});

test('another agent\'s routing claim does not block the owner from ending its own app capture', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await f.tools.set_proxy_routing({ domains: ['api.peer.test'], pac_port: 0 }, peer);
  await start(f, { force: true });
  assert.equal((await f.tools.stop_app_capture({}, owner)).status, 'app_capture_stopped');
  // The whole proxy is still protected by the peer's claim.
  await assert.rejects(f.tools.stop_proxy({}, owner), { code: 'OTHER_CLIENTS_ACTIVE' });
});

test('expiry firing while the capture is being renewed waits for the renewal and then does nothing', async t => {
  let gate = null;
  const network = fakeNetworksetup();
  const run = async (file, args) => { if (gate && args[0] === '-setautoproxyurl') await gate.promise; return network.run(file, args); };
  const f = await fixture(t, { run });
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 60 });
  const first = f.armed.findLast(timer => timer.ms === LEASE_CHECK_MS);
  gate = Promise.withResolvers();
  let settled = false;
  const renewal = start(f, { duration_seconds: 600 }).finally(() => { settled = true; });
  await new Promise(resolve => setTimeout(resolve, 50)); // renewal is now inside networksetup
  assert.equal(settled, false, 'renewal is blocked inside networksetup');
  f.jump(60_001);
  first.fn(); // the old deadline fires mid-renewal
  const expiry = f.drain();
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.ok(f.engine.appRoute, 'expiry did not run underneath the renewal');
  gate.resolve(); gate = null;
  const renewed = await renewal;
  await expiry;
  assert.equal(renewed.status, 'capturing_app');
  assert.ok(f.engine.appRoute, 'the renewed capture is still running');
  assert.equal(network.actual.enabled, true);
});

// Wave 2 / W1 ---------------------------------------------------------------

test('app capture expiry is enforced after the Mac sleeps past the deadline', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 3600 });
  assert.ok(f.armed.length && f.armed.every(timer => timer.ms <= LEASE_CHECK_MS), 'no timer outlasts the lease check cap');
  f.jump(8 * 3600_000); // lid closed for 8 h: no timer fired meanwhile
  const pending = [...f.timers.values()];
  assert.equal(pending.length, 1, 'one expiry timer is pending');
  f.timers.clear();
  await pending[0].fn(); // the first late firing after wake
  await f.drain();
  assert.equal(f.engine.appRoute, null, 'one firing ends the overdue capture');
  assertRestoredOff(f.net.actual);
  assert.ok(f.armed.every(timer => timer.ms <= LEASE_CHECK_MS));
});

test('expiry stops an engine that start_app_capture started, like stop_app_capture', async t => {
  const f = await fixture(t);
  await start(f, { duration_seconds: 60 });
  assert.equal(f.engine.isRunning(), true);
  await f.advance(60_001);
  assert.equal(f.engine.appRoute, null);
  assert.equal(f.engine.isRunning(), false, 'the proxy app capture started is stopped at expiry');
  assert.equal((await readState()).capture_scope, null);
});

test('ending app capture keeps a proxy it started while another live client uses it', async t => {
  for (const variant of ['participant', 'lease', 'reverse-proxy', 'expiry-participant']) {
    const f = await fixture(t);
    await start(f, { duration_seconds: 60 });
    if (variant.endsWith('participant')) await start(f, {}, peer);
    if (variant === 'lease') await f.tools.acquire_capture_lease({ task_id: peer.task_id }, peer);
    if (variant === 'reverse-proxy') await f.tools.create_reverse_proxy({ id: 'peer-backend', target_url: 'http://127.0.0.1:9' }, peer);
    if (variant === 'expiry-participant') {
      await f.advance(60_001);
      assert.equal(f.engine.appRoute, null, variant);
      assert.equal(f.engine.isRunning(), true, variant);
    } else {
      const stopped = await f.tools.stop_app_capture({}, owner);
      assert.equal(stopped.status, 'app_capture_stopped', variant);
      assert.equal(stopped.proxy_running, true, variant);
      assert.equal(stopped.proxy_stopped, false, variant);
      assert.equal(stopped.proxy_kept_reason, 'other_clients_active', variant);
      const schema = MCP_TOOLS.find(tool => tool.name === 'stop_app_capture').outputSchema;
      assert.equal(schema.safeParse(successToolResult('stop_app_capture', {}, stopped).structuredContent).success, true);
    }
    if (variant === 'reverse-proxy') assert.equal((await f.tools.list_reverse_proxies({}, peer)).reverse_proxies.length, 1);
    await f.tools.stop_proxy({ force: true }, owner);
  }
});

test('stop_app_capture reports that it stopped the proxy it started', async t => {
  const f = await fixture(t);
  await start(f);
  const stopped = await f.tools.stop_app_capture({}, owner);
  assert.equal(stopped.proxy_stopped, true);
  assert.equal(stopped.proxy_kept_reason, null);
  const schema = MCP_TOOLS.find(tool => tool.name === 'stop_app_capture').outputSchema;
  assert.equal(schema.safeParse(successToolResult('stop_app_capture', {}, stopped).structuredContent).success, true);
});

test('finish_capture_task releases the lease and reports app_capture_error when ending the capture fails', async t => {
  const f = await fixture(t);
  const lease = await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
  await start(f);
  const realStop = f.engine.stop.bind(f.engine);
  f.engine.stop = async () => { throw Object.assign(new Error('engine stop failed'), { code: 'ENGINE_STOP_FAILED' }); };
  t.after(() => { f.engine.stop = realStop; });
  const finished = await f.tools.finish_capture_task({ capture_lease_id: lease.capture_lease_id }, owner);
  assert.equal(finished.app_capture_stopped, false);
  assert.deepEqual(finished.app_capture_error, { message: 'engine stop failed', code: 'ENGINE_STOP_FAILED' });
  assert.equal(finished.lease_released, true);
  assert.equal((await f.tools.get_proxy_status({}, owner)).capture_lease.active, false, 'the lease is released');
  f.engine.stop = realStop;
});

test('a renewal whose routing apply is rolled back ends the capture instead of leaving it unrouted', async t => {
  let failNext = false;
  const network = fakeNetworksetup();
  const run = async (file, args) => {
    if (failNext && args[0] === '-setautoproxyurl') { failNext = false; throw new Error('networksetup failed'); }
    return network.run(file, args);
  };
  const f = await fixture(t, { run });
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 60 });
  failNext = true;
  await assert.rejects(start(f, { duration_seconds: 600 }), /networksetup failed/);
  const state = await readState();
  assert.ok(!(state.routing_active === false && state.capture_scope), 'not left unrouted with a capture scope');
  assert.equal(f.engine.appRoute, null, 'the capture was ended cleanly');
  assert.equal(state.capture_scope, null);
  assertRestoredOff(network.actual);
  assert.equal(f.engine.isRunning(), true, 'the shared proxy keeps running');
});

test('a renewal refused before routing changes keeps the old capture and its old deadline', async t => {
  let webProxyOn = false;
  const network = fakeNetworksetup();
  const run = async (file, args) => (webProxyOn && args[0] === '-getwebproxy') ? { stdout: 'Enabled: Yes\n' } : network.run(file, args);
  const f = await fixture(t, { run });
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await start(f, { duration_seconds: 60 });
  webProxyOn = true;
  await assert.rejects(start(f, { duration_seconds: 600 }), { code: 'ROUTING_CONFLICT' });
  webProxyOn = false;
  assert.ok(f.engine.appRoute, 'the old capture keeps running');
  assert.equal((await readState()).routing_active, true);
  await f.advance(60_001);
  assert.equal(f.engine.appRoute, null, 'the old deadline still applies');
});

test('a reconnected owner (new client id, same task) counts as the owner', async t => {
  const reconnected = { client_id: 'client-owner-2', task_id: owner.task_id };
  for (const tool of ['stop_app_capture', 'finish_capture_task']) {
    const f = await fixture(t, { alive: new Set([owner.client_id, peer.client_id, reconnected.client_id]) });
    await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
    await start(f);
    await start(f, {}, peer); // a live participant
    f.alive.delete(owner.client_id);
    if (tool === 'stop_app_capture') {
      assert.equal((await f.tools.stop_app_capture({}, reconnected)).status, 'app_capture_stopped', tool);
    } else {
      // A live participant still keeps finish_capture_task from ending it; drop it first.
      await f.tools.stop_app_capture({ force: true }, owner).catch(() => {});
      await start(f);
      f.alive.delete(owner.client_id);
      const lease = await f.tools.acquire_capture_lease({ task_id: reconnected.task_id }, reconnected);
      const finished = await f.tools.finish_capture_task({ capture_lease_id: lease.capture_lease_id }, reconnected);
      assert.equal(finished.app_capture_stopped, true, tool);
    }
    assert.equal(f.engine.appRoute, null, tool);
    await f.tools.stop_proxy({ force: true }, owner);
  }
});

test('taking a task back by its lease token moves its routing claim and app-capture access to the new client id', async t => {
  const reconnected = { client_id: 'client-owner-2', task_id: owner.task_id };
  const f = await fixture(t, { alive: new Set([owner.client_id, peer.client_id, reconnected.client_id]) });
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  const lease = await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
  await f.tools.set_proxy_routing({ domains: ['own.test'], duration_seconds: 7200, capture_lease_id: lease.capture_lease_id }, owner);
  await start(f, { capture_lease_id: lease.capture_lease_id });
  f.alive.delete(owner.client_id); // the bridge restarted with a new client id
  const adopted = await f.tools.acquire_capture_lease({ task_id: owner.task_id, capture_lease_id: lease.capture_lease_id }, reconnected);
  assert.equal(adopted.status, 'adopted');
  // The claim now belongs to the new client: clearing "mine" removes it.
  const cleared = await f.tools.clear_proxy_routing({ capture_lease_id: lease.capture_lease_id }, reconnected);
  assert.deepEqual(cleared.removed_claims.map(c => [c.client_id, c.task_id]), [[reconnected.client_id, owner.task_id]]);
  assert.deepEqual(cleared.removed_other_claims, []);
  // Rules the new client adds apply to the running app capture.
  assert.equal(f.engine.appRoute.inScope({ client_id: reconnected.client_id }), true);
  assert.equal(f.engine.appRoute.inScope({ client_id: peer.client_id }), false);
});

test('a legacy client that joined the capture blocks the owner\'s automatic end in finish_capture_task', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  const lease = await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
  await start(f);
  const joined = await start(f, {}, {}); // a bridge without client identity
  assert.equal(joined.reused, true);
  const finished = await f.tools.finish_capture_task({ capture_lease_id: lease.capture_lease_id }, owner);
  assert.equal(finished.app_capture_stopped, false);
  assert.ok(f.engine.appRoute, 'the legacy client still uses the capture');
});

test('an identical retry that omits udid reuses the capture started for the resolved Simulator', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  await f.tools.start_app_capture({ bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  const again = await f.tools.start_app_capture({ bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.equal(again.reused, true);
  assert.equal(again.scope.device_id, UDID);
});
