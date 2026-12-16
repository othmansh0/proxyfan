// Simulator-tool follow-ups: Xcode Preview boot guard, restart_sim_apps result
// shape and routing after stop_proxy. Every xcrun/simctl call goes to an
// injected fake, networksetup is a fake runner, HOME is a temporary directory
// where it is read, and node --test provides a per-process temporary state home.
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
import { clearState } from '../src/lib/state.mjs';
import { MCP_TOOLS } from '../src/lib/mcp-contract.mjs';
import { setSimulatorCommandRunnerForTests } from '../src/lib/sim.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const XCODE = '/Applications/Xcode.app/Contents/Developer';
const IOS = 'com.apple.CoreSimulator.SimRuntime.iOS-26-0';
const PHONE = 'AAAAAAAA-0000-0000-0000-000000000001';
const PHONE2 = 'AAAAAAAA-0000-0000-0000-000000000002';

// Anything not faked must never reach a real Simulator.
const refuse = async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); };
setSimulatorCommandRunnerForTests(refuse);

function useFakeXcode(t, devices) {
  const calls = [];
  setSimulatorCommandRunnerForTests(async (file, args, { developerDir } = {}) => {
    calls.push({ file, args, developerDir });
    if (file === '/usr/bin/xcode-select') return { stdout: `${XCODE}\n` };
    if (file === '/usr/bin/xcodebuild') return { stdout: 'Xcode 26.0\nBuild version 17A1\n' };
    if (file !== '/usr/bin/xcrun') return refuse(file, args);
    if (args[0] === '--find') return { stdout: '/fake/simctl\n' };
    const simctl = args.slice(args.indexOf('simctl') + 1);
    const [verb] = simctl[0] === '--set' ? simctl.slice(2) : simctl;
    if (verb === 'help') return { stdout: 'add-root-cert add-cert reset\n', stderr: '' };
    if (verb === 'list') return { stdout: JSON.stringify({ devices: { [IOS]: devices.map(d => ({ isAvailable: true, ...d })) } }) };
    if (['keychain', 'bootstatus', 'shutdown', 'terminate', 'launch'].includes(verb)) return { stdout: '' };
    return refuse(file, args);
  });
  t.after(() => setSimulatorCommandRunnerForTests(refuse));
  const udidOf = c => { const s = c.args.slice(c.args.indexOf('simctl') + 1); return (s[0] === '--set' ? s.slice(2) : s)[1]; };
  const verbOf = c => { const s = c.args.slice(c.args.indexOf('simctl') + 1); return (s[0] === '--set' ? s.slice(2) : s)[0]; };
  return { calls, booted: () => calls.filter(c => verbOf(c) === 'bootstatus').map(udidOf) };
}

async function tempHome(t) {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-w10-home-'));
  const previous = process.env.HOME;
  process.env.HOME = home;
  t.after(() => { process.env.HOME = previous; });
  const previews = path.join(home, 'previews');
  await fs.mkdir(previews);
  return previews;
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
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  const network = fakeNetworksetup();
  const pac = new PacServer();
  const tools = makeTools({ engine: new ProxyEngine(), pacServer: pac, mode: 'daemon', run: network.run, select: async () => 'Fake',
    pacPort: 0, setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => false },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), ...extra });
  t.after(async () => {
    await tools.stop_proxy({ force: true }).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    await pac.stop();
  });
  return { tools, network };
}

test('item 4: setup_xcode_preview_certificate with boot_shutdown requires device_ids', async t => {
  await ensureCA();
  const previews = await tempHome(t);
  const fake = useFakeXcode(t, [{ udid: PHONE, name: 'Preview 1', state: 'Shutdown' }, { udid: PHONE2, name: 'Preview 2', state: 'Shutdown' }]);
  const { tools } = await toolsFixture(t);
  await assert.rejects(tools.setup_xcode_preview_certificate({ scope: 'all_available', boot_shutdown: true, preview_device_set: previews }),
    error => error.code === 'DEVICE_IDS_REQUIRED' && error.message === 'boot_shutdown=true requires explicit device_ids.' && error.recovery.length > 0);
  assert.deepEqual(fake.booted(), []);
  // Named preview devices still boot; the others are left alone.
  const report = await tools.setup_xcode_preview_certificate({ scope: 'all_available', boot_shutdown: true, device_ids: [PHONE], preview_device_set: previews });
  assert.equal(report.ok, true);
  assert.deepEqual(fake.booted(), [PHONE]);
  // The MCP input schema accepts device_ids.
  const def = MCP_TOOLS.find(x => x.name === 'setup_xcode_preview_certificate');
  assert.equal(def.inputSchema.device_ids.safeParse([PHONE]).success, true);
});

test('item 5: restart_sim_apps reports skipped as an array without claims', async t => {
  for (const [args, report, expected] of [
    [{ udid: PHONE, bundle_id: 'com.example.app' }, { ok: false, restarted: [], failed: [], devices: [{ udid: PHONE, status: 'not_booted' }], skipped: `Simulator ${PHONE} is not booted.` },
      [{ udid: PHONE, reason: `Simulator ${PHONE} is not booted.` }]],
    [{ bundle_id: 'com.example.app' }, { ok: true, restarted: [], failed: [], skipped: 'no booted simulators' }, [{ reason: 'no booted simulators' }]],
    [{ all: true }, { ok: true, restarted: [{ udid: PHONE, restarted_bundles: ['a'] }], failed: [], devices: [{ udid: PHONE, status: 'restarted' }] }, []],
  ]) {
    const { tools } = await toolsFixture(t, { restartApps: async () => report });
    const result = await tools.restart_sim_apps({ force: true, ...args });
    assert.deepEqual(result.skipped, expected);
    assert.equal(result.ok, report.ok);
    assert.deepEqual(result.restarted, report.restarted);
    assert.deepEqual(result.devices ?? [], report.devices ?? []);
  }
});

test('item 6: set_proxy_routing works again after stop_proxy and start_proxy', async t => {
  const { tools, network } = await toolsFixture(t);
  await tools.start_proxy({ port: 0 });
  assert.equal((await tools.set_proxy_routing({ domains: ['first.test'] })).status, 'routing_on');
  assert.equal(network.actual.enabled, true);
  await tools.stop_proxy({});
  assert.equal(network.actual.enabled, false);
  await tools.start_proxy({ port: 0 });
  const again = await tools.set_proxy_routing({ domains: ['second.test'] });
  assert.equal(again.status, 'routing_on');
  assert.equal(network.actual.enabled, true);
  assert.match(network.actual.url, /proxy\.pac/);
});
