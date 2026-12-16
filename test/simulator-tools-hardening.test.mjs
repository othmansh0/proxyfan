// Simulator certificate and device tool hardening. Every xcrun/simctl call goes
// to an injected fake; networksetup is a fake runner; state lives in the
// per-process temporary home that node --test provides.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import * as mockttp from 'mockttp';
import { STATE_DIR } from '../src/lib/config.mjs';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine, ensureCA, validateCA, CA_DIR } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState } from '../src/lib/state.mjs';
import { MCP_TOOLS } from '../src/lib/mcp-contract.mjs';
import { setupSimulatorRouting } from '../src/lib/simulator-routing.mjs';
import { verifySimulatorCertificate } from '../src/lib/simulator-probe.mjs';
import {
  setSimulatorCommandRunnerForTests, setupSimulatorCertificates, restartSimApps, simulatorPreflight, watchSimulators, listSimulators,
} from '../src/lib/sim.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const XCODE = '/Applications/Xcode.app/Contents/Developer';
const IOS = 'com.apple.CoreSimulator.SimRuntime.iOS-26-0';
const WATCH = 'com.apple.CoreSimulator.SimRuntime.watchOS-26-0';
const PHONE = 'AAAAAAAA-0000-0000-0000-000000000001';
const PHONE2 = 'AAAAAAAA-0000-0000-0000-000000000002';
const WATCHDEV = 'BBBBBBBB-0000-0000-0000-000000000001';

// Anything not faked must never reach a real Simulator.
const refuse = async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); };
setSimulatorCommandRunnerForTests(refuse);

function fakeXcode({ devices = [], failDirs = [], failList = () => false, keychain = async () => {}, launch = async () => {}, running = {} } = {}) {
  const calls = [];
  const runner = async (file, args, { developerDir } = {}) => {
    calls.push({ file, args, developerDir });
    if (failDirs.includes(developerDir)) throw Object.assign(new Error('xcrun: error: unable to find utility "simctl"'), { stderr: 'unable to find utility "simctl"' });
    if (file === '/usr/bin/xcode-select') return { stdout: `${XCODE}\n` };
    if (file === '/usr/bin/xcodebuild') return { stdout: 'Xcode 26.0\nBuild version 17A1\n' };
    if (file !== '/usr/bin/xcrun') return refuse(file, args);
    if (args[0] === '--find') return { stdout: '/fake/simctl\n' };
    const [verb, ...rest] = args.slice(1);
    if (verb === 'help') return { stdout: 'add-root-cert add-cert reset\n', stderr: '' };
    if (verb === 'list') {
      if (failList()) throw Object.assign(new Error('CoreSimulator restarting'), { stderr: 'CoreSimulator restarting' });
      const grouped = {};
      for (const { runtime = IOS, ...device } of devices) (grouped[runtime] ??= []).push({ isAvailable: true, ...device });
      return { stdout: JSON.stringify({ devices: grouped }) };
    }
    if (verb === 'keychain') { await keychain(rest[0]); return { stdout: '' }; }
    if (['bootstatus', 'shutdown', 'terminate'].includes(verb)) return { stdout: '' };
    if (verb === 'launch') { await launch(rest[0], rest[1]); return { stdout: '' }; }
    if (verb === 'spawn') return { stdout: (running[rest[0]] ?? []).map(b => `123\t0\tUIKitApplication:${b}[ab12][rb-legacy]`).join('\n') };
    return refuse(file, args);
  };
  const simctl = verb => calls.filter(c => c.args[0] === 'simctl' && c.args[1] === verb);
  return { runner, calls, simctl };
}

function useFake(t, options) {
  const fake = fakeXcode(options);
  setSimulatorCommandRunnerForTests(fake.runner);
  t.after(() => setSimulatorCommandRunnerForTests(refuse));
  return fake;
}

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

async function toolsFixture(t, extra = {}) {
  await clearState();
  const engine = new ProxyEngine();
  const tools = makeTools({ engine, pacServer: new PacServer(), mode: 'daemon', run: fakeNetworksetup().run, select: async () => 'Fake',
    pacPort: 0, setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => false },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), ...extra });
  t.after(async () => {
    await tools.stop_sim_watcher().catch(() => {});
    await tools.stop_proxy({ force: true }).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
  });
  return { engine, tools };
}

// A CA path that does not exist keeps get_certificate_status away from the
// real login keychain.
const absentCa = () => path.join(STATE_DIR, 'absent-ca', 'cert.pem');

test('item 1: rotating the CA resets the private key together with the certificate', async t => {
  const { engine, tools } = await toolsFixture(t);
  await ensureCA();
  engine.caCertPath = '/custom/ca/cert.pem';
  engine.caKeyPath = '/custom/ca/key.pem';
  const rotation = await tools.rotate_certificate_authority({ remove_host_trust: false });
  assert.equal(rotation.rotated, true);
  assert.equal(engine.caKeyPath, path.join(CA_DIR, 'key.pem'));
  await validateCA(engine.caKeyPath, engine.caCertPath);
});

test('item 2: diagnose_ios_capture says TLS interception of IP-literal hosts is unsupported', async t => {
  useFake(t);
  const { engine, tools } = await toolsFixture(t);
  engine.caCertPath = absentCa();
  for (const hostname of ['10.0.0.5', '[::1]', 'fe80::1']) {
    const report = await tools.diagnose_ios_capture({ hostname });
    const item = report.findings.find(f => f.code === 'IP_LITERAL_HOST_NOT_INTERCEPTABLE');
    assert.ok(item, hostname);
    assert.equal(item.severity, 'warning');
    assert.match(item.message, /CA trust is not the cause/);
  }
  const named = await tools.diagnose_ios_capture({ hostname: 'api.example.com' });
  assert.equal(named.findings.some(f => f.code === 'IP_LITERAL_HOST_NOT_INTERCEPTABLE'), false);
});

test('item 3: default certificate setup covers iOS Simulators only; explicit devices pass through', async t => {
  const { certPath } = await ensureCA();
  const fake = useFake(t, { devices: [
    { udid: PHONE, name: 'iPhone', state: 'Booted' },
    { udid: WATCHDEV, name: 'Watch', state: 'Booted', runtime: WATCH },
  ] });
  const report = await setupSimulatorCertificates({ cert_path: certPath });
  assert.equal(report.ok, true);
  assert.deepEqual(report.results.map(r => r.udid), [PHONE]);
  assert.deepEqual(fake.simctl('keychain').map(c => c.args[2]), [PHONE]);

  const explicit = await setupSimulatorCertificates({ cert_path: certPath, device_ids: [WATCHDEV] });
  assert.deepEqual(explicit.results.map(r => [r.udid, r.status]), [[WATCHDEV, 'trusted_root_imported']]);
});

test('item 3: an unrelated device failing verification does not block routing for the targeted device', async () => {
  const trusted = [PHONE, PHONE2].map(udid => ({ udid, status: 'trusted_root_imported' }));
  const trustCalls = [];
  let routed = false;
  const result = await setupSimulatorRouting({
    certPath: '/ca.pem', keyPath: '/key.pem', deviceIds: [PHONE],
    trust: async (...args) => { trustCalls.push(args); return { ok: true, trusted, results: trusted, preflight: { developer_dir: XCODE } }; },
    verify: async ({ udid }) => udid === PHONE ? { ok: true, system_tls_verified: true } : { ok: false, system_tls_verified: false, error: 'watch probe' },
    applyRouting: async () => { routed = true; return { status: 'routing_on' }; },
  });
  assert.deepEqual(trustCalls[0][1], { device_ids: [PHONE] });
  assert.equal(routed, true);
  assert.deepEqual(result.trust.verification_failures.map(f => f.device_id), [PHONE2]);
  assert.equal(result.trust.trusted.find(s => s.udid === PHONE).system_tls_verified, true);
  assert.equal(result.trust.trusted.find(s => s.udid === PHONE2).system_tls_verified, undefined);

  // The targeted device failing still blocks routing, with every failure listed.
  await assert.rejects(setupSimulatorRouting({
    certPath: '/ca.pem', keyPath: '/key.pem', deviceIds: [PHONE2],
    trust: async () => ({ ok: true, trusted, results: trusted }),
    verify: async ({ udid }) => ({ ok: udid === PHONE, system_tls_verified: udid === PHONE }),
    applyRouting: async () => assert.fail('routing must stay off'),
  }), error => error.code === 'SIMULATOR_TLS_VERIFICATION_FAILED' && error.details.device_id === PHONE2 && error.details.failures.length === 1);
});

test('item 3: native TLS verification refuses a non-iOS Simulator without building the probe', async t => {
  useFake(t, { devices: [] });
  const result = await verifySimulatorCertificate({ udid: WATCHDEV, certPath: '/ca.pem', keyPath: '/key.pem',
    list: async () => ({ preflight: { ok: true, developer_dir: XCODE }, simulators: [{ udid: WATCHDEV, state: 'Booted', runtime: WATCH }] }) });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'SIMULATOR_PLATFORM_UNSUPPORTED');
});

test('item 4: restart_sim_apps needs a udid, bundle_id or all: true', async t => {
  const calls = [];
  const { tools } = await toolsFixture(t, { restartApps: async (args) => { calls.push(args); return { ok: true, restarted: [], failed: [] }; } });
  await assert.rejects(tools.restart_sim_apps({ force: true }), error => error.code === 'RESTART_TARGET_REQUIRED' && error.recovery.length > 0);
  assert.equal(calls.length, 0);
  await tools.restart_sim_apps({ force: true, all: true });
  assert.equal(calls.length, 1);
  await assert.rejects(restartSimApps({}), { code: 'RESTART_TARGET_REQUIRED' });

  const schema = MCP_TOOLS.find(tool => tool.name === 'restart_sim_apps').inputSchema;
  assert.equal(schema.bundle_id.safeParse('').success, false);
  assert.equal(schema.bundle_id.safeParse('com.example app').success, false);
  assert.equal(schema.bundle_id.safeParse('com.example.app').success, true);
  assert.equal(schema.all.safeParse(true).success, true);
});

test('item 5: a Booting Simulator is never shut down and a Shutting Down one is not booted', async t => {
  const { certPath } = await ensureCA();
  const fake = useFake(t, { devices: [
    { udid: PHONE, name: 'Booting', state: 'Booting' },
    { udid: PHONE2, name: 'Stopping', state: 'Shutting Down' },
  ] });
  const report = await setupSimulatorCertificates({ cert_path: certPath, device_ids: [PHONE, PHONE2], boot_shutdown: true });
  const byId = Object.fromEntries(report.results.map(r => [r.udid, r]));
  assert.equal(byId[PHONE].status, 'trusted_root_imported');
  assert.equal(byId[PHONE2].status, 'shutting_down');
  assert.equal(report.ok, false);
  assert.deepEqual(fake.simctl('bootstatus').map(c => c.args[2]), [PHONE]);
  assert.deepEqual(fake.simctl('shutdown'), []);
  assert.deepEqual(fake.simctl('keychain').map(c => c.args[2]), [PHONE]);
});

test('item 6: restartSimApps reports shut-down, unknown and fully failed devices honestly', async t => {
  const fake = useFake(t, {
    devices: [{ udid: PHONE, name: 'Off', state: 'Shutdown' }, { udid: PHONE2, name: 'On', state: 'Booted' }],
    launch: async () => { throw Object.assign(new Error('launch failed'), { stderr: 'launch failed' }); },
  });
  const off = await restartSimApps({ udid: PHONE, bundle_id: 'com.example.app' });
  assert.equal(off.ok, false);
  assert.deepEqual(off.devices.map(d => [d.udid, d.status]), [[PHONE, 'not_booted']]);
  const unknown = await restartSimApps({ udid: WATCHDEV, bundle_id: 'com.example.app' });
  assert.equal(unknown.ok, false);
  assert.deepEqual(unknown.devices.map(d => [d.udid, d.status]), [[WATCHDEV, 'not_found']]);
  assert.deepEqual(fake.simctl('launch'), []);

  const failing = await restartSimApps({ udid: PHONE2, bundle_id: 'com.example.app' });
  assert.equal(failing.ok, false);
  assert.deepEqual(failing.restarted, []);
  assert.deepEqual(failing.failed.map(f => f.udid), [PHONE2]);
  assert.equal(failing.devices[0].status, 'failed');
});

test('item 6: the restart_sim_apps merge keeps skipped devices and the failure', async t => {
  const { tools } = await toolsFixture(t, { restartApps: async ({ udid }) => ({ ok: false, restarted: [], failed: [],
    devices: [{ udid, status: 'not_booted' }], skipped: `Simulator ${udid} is not booted.` }) });
  const result = await tools.restart_sim_apps({ force: true, udid: PHONE, bundle_id: 'com.example.app' });
  assert.equal(result.ok, false);
  assert.deepEqual(result.skipped, [{ udid: PHONE, reason: `Simulator ${PHONE} is not booted.` }]);
  assert.deepEqual(result.devices, [{ udid: PHONE, status: 'not_booted' }]);
});

test('item 7: a restart failure never marks an imported CA as failed; an existing CA still restarts the bundle', async t => {
  const { certPath } = await ensureCA();
  const fake = useFake(t, {
    devices: [{ udid: PHONE, name: 'New', state: 'Booted' }, { udid: PHONE2, name: 'Existing', state: 'Booted' }],
    keychain: async udid => { if (udid === PHONE2) throw Object.assign(new Error('dup'), { stderr: 'errSecDuplicateItem (-25299)' }); },
    launch: async udid => { if (udid === PHONE) throw Object.assign(new Error('launch failed'), { stderr: 'launch failed' }); },
  });
  const report = await setupSimulatorCertificates({ cert_path: certPath, device_ids: [PHONE, PHONE2], restart_apps: true, bundle_id: 'com.example.app' });
  const byId = Object.fromEntries(report.results.map(r => [r.udid, r]));
  assert.equal(byId[PHONE].status, 'trusted_root_imported');
  assert.equal(byId[PHONE].certificate_imported, true);
  assert.deepEqual(byId[PHONE].restart.failed.map(f => f.udid), [PHONE]);
  assert.equal(byId[PHONE2].status, 'already_present_unverified');
  assert.deepEqual(byId[PHONE2].restart.restarted.map(r => r.restarted_bundles), [['com.example.app']]);
  assert.deepEqual(fake.simctl('launch').map(c => c.args[2]).sort(), [PHONE, PHONE2].sort());
  assert.deepEqual(report.restart_failed.map(f => f.udid), [PHONE]);
  assert.equal(report.ok, true);
});

test('item 8: a running watcher imports a rotated CA on Simulators it already reconciled', async t => {
  const certPath = path.join(STATE_DIR, 'watcher-ca', 'cert.pem');
  await fs.mkdir(path.dirname(certPath), { recursive: true });
  await fs.writeFile(certPath, (await mockttp.generateCACertificate({ subject: { commonName: 'first' } })).cert);
  const imports = [];
  const stop = watchSimulators({ interval: 2000, certPath: () => certPath,
    list: async () => ({ preflight: { ok: true, developer_dir: XCODE }, simulators: [{ udid: PHONE, name: 'iPhone', state: 'Booted' }] }),
    trust: async (udid, cert) => { imports.push([udid, cert]); } });
  t.after(() => stop());
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal(imports.length, 1);
  await fs.writeFile(certPath, (await mockttp.generateCACertificate({ subject: { commonName: 'rotated' } })).cert);
  await new Promise(resolve => setTimeout(resolve, 2300));
  assert.deepEqual(imports, [[PHONE, certPath], [PHONE, certPath]]);
});

test('item 9: the watcher reuses its start-up preflight and re-runs it only after a failure', async t => {
  let failNext = true;
  const fake = useFake(t, { devices: [{ udid: PHONE, name: 'iPhone', state: 'Booted' }], failList: () => failNext });
  const events = [];
  const stop = watchSimulators({ interval: 2000, certPath: '/ca.pem', list: listSimulators,
    preflight: { ok: true, developer_dir: XCODE }, trust: async () => {}, onResult: r => events.push(r.status) });
  t.after(() => stop());
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.deepEqual(events, ['watcher_error']);
  assert.equal(fake.calls.filter(c => c.file === '/usr/bin/xcodebuild').length, 0);
  failNext = false;
  await new Promise(resolve => setTimeout(resolve, 2300));
  assert.deepEqual(events, ['watcher_error', 'trusted_root_imported']);
  assert.equal(fake.calls.filter(c => c.file === '/usr/bin/xcodebuild').length, 1);
});

test('item 10: an explicit developer_dir accepts an .app path and is never silently replaced', async t => {
  const custom = '/Applications/Xcode-beta.app';
  const fake = useFake(t, { failDirs: ['/Applications/Broken.app/Contents/Developer'] });
  const ok = await simulatorPreflight({ developer_dir: custom });
  assert.equal(ok.ok, true);
  assert.equal(ok.developer_dir, `${custom}/Contents/Developer`);

  fake.calls.length = 0;
  const broken = await simulatorPreflight({ developer_dir: '/Applications/Broken.app' });
  assert.equal(broken.ok, false);
  assert.equal(broken.code, 'XCODE_DEVELOPER_DIR_UNUSABLE');
  assert.equal(broken.developer_dir, '/Applications/Broken.app/Contents/Developer');
  assert.deepEqual([...new Set(fake.calls.map(c => c.developerDir))], ['/Applications/Broken.app/Contents/Developer']);
});

test('item 11: setup_simulator_certificate with boot_shutdown requires explicit device_ids', async t => {
  await ensureCA();
  const fake = useFake(t, { devices: [{ udid: PHONE, name: 'Off', state: 'Shutdown' }, { udid: PHONE2, name: 'Off 2', state: 'Shutdown' }] });
  const { tools } = await toolsFixture(t);
  await assert.rejects(tools.setup_simulator_certificate({ scope: 'all_available', boot_shutdown: true }),
    error => error.code === 'DEVICE_IDS_REQUIRED' && error.recovery.length > 0);
  assert.deepEqual(fake.simctl('bootstatus'), []);
  // Named devices still boot, then shut down again.
  const report = await tools.setup_simulator_certificate({ device_ids: [PHONE], boot_shutdown: true });
  assert.equal(report.ok, true);
  assert.deepEqual(fake.simctl('bootstatus').map(c => c.args[2]), [PHONE]);
  assert.deepEqual(fake.simctl('shutdown').map(c => c.args[2]), [PHONE]);
});

test('item 12: during app capture diagnose_ios_capture counts only the selected app\'s flows', async t => {
  useFake(t, { devices: [{ udid: PHONE, name: 'iPhone', state: 'Booted' }] });
  const appCaptureOps = {
    resolveApplication: async ({ bundle_id }) => ({ device: { udid: PHONE, name: 'Fake iPhone' }, developerDir: XCODE, appPath: '/fake/App.app', bundle_id }),
    trustDevices: async () => ({ ok: true, trusted: [{ udid: PHONE, name: 'Fake iPhone' }], failed: [], results: [] }),
    verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
    restartApp: async () => ({ restarted: [], failed: [] }),
    createClassifier: () => Object.assign(async () => 'selected', { status: () => ({ coverage: 'observed' }) }),
  };
  const { engine, tools } = await toolsFixture(t, { appCaptureOps });
  const origin = http.createServer((req, res) => res.end('ok'));
  await new Promise(resolve => origin.listen(0, '127.0.0.1', resolve));
  t.after(() => { origin.closeAllConnections(); origin.close(); });
  const started = await tools.start_app_capture({ udid: PHONE, bundle_id: 'com.example.app', port: 0, pac_port: 0 });
  assert.equal(started.status, 'capturing_app');
  engine.caCertPath = absentCa();
  // Another agent's flow, and one from a different Simulator.
  engine.flows.set('peer-1', { id: 'peer-1', attribution: 'device', device_udid: PHONE2, request: { url: 'https://peer.test/' } });
  engine.flows.set('peer-2', { id: 'peer-2', attribution: 'app', device_udid: PHONE2, request: { url: 'https://peer.test/' } });
  const before = await tools.diagnose_ios_capture({});
  assert.equal(before.checks.captured_flows, 0);
  assert.ok(before.findings.some(f => f.code === 'NO_REQUEST_OBSERVED'));
  assert.equal(before.readiness.app_traffic, 'not_observed');

  await new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: started.port, agent: false,
    path: `http://127.0.0.1:${origin.address().port}/app` }, res => { res.resume(); res.on('end', resolve); }).on('error', reject));
  await Promise.all(engine.captureWork.values());
  await Promise.all(engine.flowPersistence?.values?.() ?? []);
  const after = await tools.diagnose_ios_capture({});
  assert.equal(after.checks.captured_flows, 1);
  assert.equal(after.findings.some(f => f.code === 'NO_REQUEST_OBSERVED'), false);
});
