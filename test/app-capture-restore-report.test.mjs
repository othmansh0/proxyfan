// W14: app capture restores the exact earlier PAC, reports a failed restore
// with a ProxyFan code, and warns when web content cannot be attributed.
// Real tools, gateway and engine; networksetup, Simulator commands and app ops
// are injected fakes, the CA path read by diagnose is absent, HOME is a temp
// directory, and node --test provides a per-process temporary state home.
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState, readState, patchState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { MCP_TOOLS, successToolResult } from '../src/lib/mcp-contract.mjs';
import { setSimulatorCommandRunnerForTests } from '../src/lib/sim.mjs';
import { rejectEmptyPacUrl, emptyPacUrlError } from './fixtures/networksetup-errors.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'w14-owner', task_id: 'w14-task' };
const OLD_PAC = 'http://127.0.0.1:8081/proxy.pac';
const refuse = async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); };
setSimulatorCommandRunnerForTests(refuse);

function fakeNetwork(initial = { enabled: false, url: '' }) {
  const actual = { ...initial }, faults = {}, calls = [];
  const run = async (_file, [command, service, value]) => {
    calls.push([command, value]);
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url || '(null)'}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    await faults[`${command} ${value}`]?.(service);
    rejectEmptyPacUrl(command, value, service);
    if (command === '-setautoproxyurl') actual.url = value;
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  };
  return { run, actual, faults, calls };
}

const appOps = (attribution = {}, identity = 'other') => ({
  resolveApplication: async ({ bundle_id }) => ({ device: { udid: UDID, name: 'Fake iPhone' }, developerDir: '/fake', appPath: '/fake/Selected.app', bundle_id }),
  trustDevices: async () => ({ ok: true, trusted: [{ udid: UDID, name: 'Fake iPhone' }], failed: [], results: [] }),
  verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
  restartApp: async () => ({ restarted: [], failed: [] }),
  createClassifier: () => Object.assign(async () => identity, { status: () => ({ coverage: 'unverified', ...attribution }) }),
});

async function fixture(t, { network = fakeNetwork(), attribution, identity } = {}) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  await fs.rm(path.join(STATE_DIR, 'leases.json'), { force: true });
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-w14-home-'));
  const previousHome = process.env.HOME;
  process.env.HOME = home;
  const engine = new ProxyEngine();
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, mode: 'daemon', run: network.run, select: async () => 'Fake', pacPort: 0,
    setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: id => id === owner.client_id, list: () => [] },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: appOps(attribution, identity) });
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    await pac.stop();
    process.env.HOME = previousHome;
    await fs.rm(home, { recursive: true, force: true });
  });
  return { tools, engine, pac, net: network };
}
const start = (f, args = {}) => f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0, ...args }, owner);
const schemaOk = (name, data) => MCP_TOOLS.find(tool => tool.name === name).outputSchema.safeParse(successToolResult(name, {}, data).structuredContent).success;

test('W13: app capture over an old disabled ProxyFan PAC URL ends exactly as it started, with a clean stop', async t => {
  const original = { enabled: false, url: OLD_PAC };
  const f = await fixture(t, { network: fakeNetwork(original) });
  await start(f);
  assert.equal(f.net.actual.enabled, true);
  const stopped = await f.tools.stop_app_capture({}, owner);
  assert.equal(stopped.status, 'app_capture_stopped');
  assert.equal(stopped.routing_cleanup_error, undefined);
  assert.deepEqual(f.net.actual, original);
  assert.equal(f.net.calls.some(([command, value]) => command === '-setautoproxyurl' && !value), false);
  assert.equal((await readState()).routing_active, false);
});

test('stop_app_capture reports a failed routing restore with a ProxyFan code instead of a clean result', async t => {
  const f = await fixture(t, { network: fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' }) });
  await start(f);
  f.net.faults['-setautoproxystate off'] = service => { throw emptyPacUrlError(service); };
  const stopped = await f.tools.stop_app_capture({}, owner);
  assert.equal(stopped.routing_cleanup_error?.code, 'ROUTING_RESTORE_FAILED');
  assert.match(stopped.routing_cleanup_error.message, /networksetup/);
  assert.ok(stopped.warnings?.some(w => /routing restore failed/i.test(w)), JSON.stringify(stopped.warnings));
  assert.equal(schemaOk('stop_app_capture', stopped), true);
  assert.deepEqual(successToolResult('stop_app_capture', {}, stopped).structuredContent.warnings, stopped.warnings);
  assert.equal((await readState()).routing_active, true, 'recovery state kept');
});

test('finish_capture_task reports the routing restore failure of the app capture it ends', async t => {
  const f = await fixture(t, { network: fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' }) });
  const lease = await f.tools.acquire_capture_lease({ task_id: owner.task_id }, owner);
  await start(f);
  f.net.faults['-setautoproxystate off'] = service => { throw emptyPacUrlError(service); };
  const finished = await f.tools.finish_capture_task({ capture_lease_id: lease.capture_lease_id }, owner);
  assert.equal(finished.app_capture_stopped, true);
  assert.equal(finished.routing_cleanup_error?.code, 'ROUTING_RESTORE_FAILED');
  assert.equal(finished.lease_released, true);
  assert.equal(schemaOk('finish_capture_task', finished), true);
});

test('start_app_capture recovers an older build\'s stuck restore instead of failing with exit code 4', async t => {
  const f = await fixture(t);
  const stuckUrl = 'http://127.0.0.1:18081/proxy.pac';
  await patchState({ pid: process.pid, pac_url: stuckUrl, pac_port: 18081, network_service: 'Fake', domains: [],
    routing_active: true, routing_phase: 'restoring', routing_mode: 'legacy', prior_auto_proxy: { enabled: false, url: '' } });
  Object.assign(f.net.actual, { enabled: true, url: stuckUrl });
  const started = await start(f);
  assert.equal(started.status, 'capturing_app');
  assert.equal(f.net.calls.some(([command, value]) => command === '-setautoproxyurl' && !value), false);
  await f.tools.stop_app_capture({}, owner);
  assert.deepEqual(f.net.actual, { enabled: false, url: stuckUrl });
});

test('start_app_capture warns that Safari web content cannot be attributed', async t => {
  const f = await fixture(t);
  const safari = await start(f, { bundle_id: 'com.apple.mobilesafari' });
  const message = 'Safari loads pages through WebKit\'s networking process, which app-only capture cannot attribute. Use domain capture (set_proxy_routing) for Safari or web views.';
  assert.deepEqual(safari.warnings, [message]);
  assert.ok(successToolResult('start_app_capture', {}, safari).structuredContent.warnings.includes(message));
  assert.equal(schemaOk('start_app_capture', safari), true);
  await f.tools.stop_app_capture({}, owner);
  const other = await start(f);
  assert.equal(other.warnings, undefined);
});

test('diagnose_ios_capture warns when a WebKit networking process used the app gateway', async t => {
  const f = await fixture(t, { attribution: { webkit_networking_count: 3 } });
  await start(f);
  f.engine.caCertPath = path.join(STATE_DIR, 'absent-ca', 'cert.pem');
  const report = await f.tools.diagnose_ios_capture({});
  const item = report.findings.find(x => x.code === 'WEB_CONTENT_NOT_ATTRIBUTED');
  assert.ok(item, JSON.stringify(report.findings.map(x => x.code)));
  assert.equal(item.severity, 'warning');
  assert.match(item.message, /WebKit/);
});

test('diagnose_ios_capture has no web-content warning without WebKit connections', async t => {
  const f = await fixture(t, { attribution: { webkit_networking_count: 0 } });
  await start(f);
  f.engine.caCertPath = path.join(STATE_DIR, 'absent-ca', 'cert.pem');
  const report = await f.tools.diagnose_ios_capture({});
  assert.equal(report.findings.some(x => x.code === 'WEB_CONTENT_NOT_ATTRIBUTED'), false);
});

// On a real Simulator, Safari's WebKit connections fail the socket owner check
// (socket_owner_missing) and never reach the WebKit path check.
async function unattributedConnection(f) {
  const { port } = (await f.tools.diagnose_ios_capture({})).app_gateway;
  const net = await import('node:net');
  // CONNECT to a closed local port: the gateway classifies the client, then the local connect fails.
  await new Promise(resolve => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write('CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n'));
    socket.on('error', resolve); socket.on('close', resolve);
  });
}

test('diagnose_ios_capture warns about web content when Safari is captured and the gateway saw an unattributed connection', async t => {
  const f = await fixture(t, { attribution: { webkit_networking_count: 0 }, identity: 'unknown' });
  await start(f, { bundle_id: 'com.apple.mobilesafari' });
  f.engine.caCertPath = path.join(STATE_DIR, 'absent-ca', 'cert.pem');
  assert.equal((await f.tools.diagnose_ios_capture({})).findings.some(x => x.code === 'WEB_CONTENT_NOT_ATTRIBUTED'), false, 'no unattributed connection yet');
  await unattributedConnection(f);
  const report = await f.tools.diagnose_ios_capture({});
  assert.equal(report.app_gateway.connections.unknown, 1);
  const item = report.findings.find(x => x.code === 'WEB_CONTENT_NOT_ATTRIBUTED');
  assert.ok(item, JSON.stringify(report.findings.map(x => x.code)));
  assert.equal(item.severity, 'warning');
  assert.equal(item.details.unattributed_connections, 1);
  assert.match(item.message, /set_proxy_routing/);
});

test('diagnose_ios_capture has no web-content warning for another app with unattributed connections and no WebKit connections', async t => {
  const f = await fixture(t, { attribution: { webkit_networking_count: 0, coverage: 'degraded' }, identity: 'unknown' });
  await start(f);
  f.engine.caCertPath = path.join(STATE_DIR, 'absent-ca', 'cert.pem');
  await unattributedConnection(f);
  const report = await f.tools.diagnose_ios_capture({});
  assert.equal(report.app_gateway.connections.unknown, 1);
  assert.equal(report.findings.some(x => x.code === 'WEB_CONTENT_NOT_ATTRIBUTED'), false);
  // The degraded-coverage finding explains where web content shown by an app goes.
  const degraded = report.findings.find(x => x.code === 'APP_ATTRIBUTION_DEGRADED');
  assert.match(degraded.message, /WKWebView/);
  assert.match(degraded.message, /set_proxy_routing/);
});

test('stop_proxy reports a failed routing restore as { code, message } with a warning, like stop_app_capture', async t => {
  const f = await fixture(t, { network: fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' }) });
  await start(f);
  f.net.faults['-setautoproxystate off'] = service => { throw emptyPacUrlError(service); };
  const stopped = await f.tools.stop_proxy({}, owner);
  assert.equal(stopped.status, 'stopped_with_routing_warning');
  assert.equal(stopped.routing_cleanup_error?.code, 'ROUTING_RESTORE_FAILED');
  assert.match(stopped.routing_cleanup_error.message, /networksetup/);
  assert.ok(stopped.warnings?.some(w => /routing restore failed/i.test(w)), JSON.stringify(stopped.warnings));
  assert.equal(schemaOk('stop_proxy', stopped), true);
  assert.equal(MCP_TOOLS.find(tool => tool.name === 'stop_proxy').outputSchema
    .safeParse(successToolResult('stop_proxy', {}, { ...stopped, routing_cleanup_error: 'bare string' }).structuredContent).success, false,
    'the contract declares the { code, message } shape');
  assert.deepEqual(successToolResult('stop_proxy', {}, stopped).structuredContent.warnings, stopped.warnings);
  // The state file keeps the plain message for recovery.
  assert.equal((await readState()).cleanup_error, stopped.routing_cleanup_error.message);
});
