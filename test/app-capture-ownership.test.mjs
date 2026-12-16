// End-to-end app-only capture through the real tools, gateway and engine,
// with the Simulator side effects and networksetup replaced by fakes. Runs in
// the per-process temporary state directory that node --test provides.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer, applyPacRouting } from '../src/lib/pac.mjs';
import { createPacHost, createDaemonPacServer } from '../src/lib/pac-host.mjs';
import { clearState, readState, patchState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'client-owner', task_id: 'task-a' };
const peer = { client_id: 'client-peer', task_id: 'task-b' };

// macOS cannot clear a PAC URL: a restore with no earlier URL switches the
// flag off and leaves our inactive PAC URL.
const assertRestoredOff = actual => {
  assert.equal(actual.enabled, false);
  assert.match(actual.url, /^http:\/\/127\.0\.0\.1:\d+\/proxy\.pac$/);
};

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
    assert.equal(udid, UDID);
    return { device: { udid: UDID, name: 'Fake iPhone' }, developerDir: '/fake', appPath: '/fake/Selected.app', bundle_id };
  },
  trustDevices: async () => ({ ok: true, trusted: [{ udid: UDID, name: 'Fake iPhone' }], failed: [], results: [] }),
  verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
  restartApp: async () => ({ restarted: [], failed: [] }),
  createClassifier: () => Object.assign(async () => 'selected', { status: () => ({ coverage: 'observed' }) }),
};

async function fixture(t, { alive = new Set([owner.client_id, peer.client_id]) } = {}) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  let clock = Date.now(), seq = 0;
  const timers = new Map(); // fake timers fire in due order as the clock advances
  const net = fakeNetworksetup();
  const engine = new ProxyEngine();
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, mode: 'daemon', run: net.run, select: async () => 'Fake', pacPort: 0,
    now: () => clock, setTimer: (fn, ms = 0) => { timers.set(++seq, { fn, at: clock + ms }); return seq; }, clearTimer: id => { timers.delete(id); },
    clientRegistry: { isAlive: id => alive.has(id) },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: appOps });
  const origin = http.createServer((req, res) => res.end(`origin ${req.url}`));
  await new Promise(resolve => origin.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    origin.closeAllConnections(); origin.close();
  });
  const get = (gatewayPort, urlPath) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: gatewayPort,
    path: `http://127.0.0.1:${origin.address().port}${urlPath}`, agent: false }, res => {
    let body = ''; res.on('data', chunk => { body += chunk; }); res.on('end', () => resolve({ status: res.statusCode, body }));
  }).on('error', reject));
  const settle = async () => {
    await Promise.all(engine.captureWork.values());
    await Promise.all(engine.flowPersistence?.values?.() ?? []);
  };
  return { tools, engine, pac, net, origin, get, settle, alive,
    advance: async ms => { clock += ms; for (const [id, timer] of [...timers].sort((a, b) => a[1].at - b[1].at)) if (timer.at <= clock && timers.has(id)) { timers.delete(id); await timer.fn(); } } };
}

const appPac = (body, port) => body.includes('shExpMatch(host, "*")') && body.includes(`PROXY 127.0.0.1:${port}; DIRECT`);

test('app-only flows belong to the agent that started the capture under the default scope', async t => {
  const f = await fixture(t);
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.equal(started.status, 'capturing_app');
  const response = await f.get(started.port, '/first');
  assert.equal(response.status, 200);
  await f.settle();

  const mine = await f.tools.get_flows({}, owner);
  assert.equal(mine.scope_applied, 'mine');
  assert.equal(mine.flows.length, 1);
  assert.equal(mine.hidden_count, 0);
  const all = await f.tools.get_flows({ scope: 'all' }, owner);
  assert.deepEqual(all.flows.map(flow => [flow.owner_client, flow.device_udid, flow.attribution]),
    [[owner.client_id, UDID, 'app']]);
  const waited = await f.tools.wait_for_flow({ include_existing: true, timeout_ms: 200 }, owner);
  assert.equal(waited.matched, true);
  const detail = await f.tools.get_flow_detail({ flow_id: mine.flows[0].id, body_mode: 'none' }, owner);
  assert.equal(detail.id, mine.flows[0].id);

  // Another identified agent that did not start or join the capture keeps isolation.
  const other = await f.tools.get_flows({}, peer);
  assert.equal(other.flows.length, 0);
  assert.equal(other.hidden_count, 1);
  // Joining the same app capture shares its evidence.
  const joined = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app' }, peer);
  assert.equal(joined.reused, true);
  assert.equal((await f.tools.get_flows({}, peer)).flows.length, 1);
});

test('the owner\'s breakpoints pause app-only traffic instead of skipping it as out of scope', async t => {
  const f = await fixture(t);
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  await f.tools.create_breakpoint({ url: `http://127.0.0.1:${f.origin.address().port}/bp`, direction: 'request', timeout_ms: 10_000 }, owner);
  const pending = f.get(started.port, '/bp');
  let paused = [];
  for (let attempt = 0; attempt < 100 && !paused.length; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 20));
    paused = (await f.tools.list_pending_breakpoints({}, owner)).breakpoints ?? [];
  }
  assert.equal(paused.length, 1, 'request paused at the breakpoint');
  await f.tools.resolve_breakpoint({ breakpoint_id: paused[0].id, action: 'continue' }, owner);
  assert.equal((await pending).status, 200);
});

test('a running proxy (the installed daemon) is reused instead of refusing app capture', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  const enginePort = f.engine.port;
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.equal(started.reused_running_proxy, true);
  assert.equal(f.engine.port, enginePort);
  assert.equal((await f.get(started.port, '/reused')).status, 200);
  await assert.rejects(f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.other', port: 0, pac_port: 0 }, owner),
    { code: 'CAPTURE_ALREADY_RUNNING' });
});

test('claim expiry, peer clears and presence loss never rewrite or clear the app-capture PAC', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0, auto_setup: false }, owner);
  // Leftover claims: the caller's own, and one from a peer that has since died.
  await f.tools.set_proxy_routing({ domains: ['own.test'], duration_seconds: 600 }, owner);
  await f.tools.set_proxy_routing({ domains: ['peer.test'], duration_seconds: 1200 }, peer);
  f.alive.delete(peer.client_id);
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.ok(appPac(f.pac.body, started.port));
  assert.ok(f.engine.appRoute, 'the app capture is running');

  await f.advance(600_001); // the owner's claim expires
  assert.ok(appPac(f.pac.body, started.port), 'expiry did not rewrite the PAC');
  await f.tools.clear_proxy_routing({}, peer);
  assert.ok(appPac(f.pac.body, started.port), 'a peer clear did not tear down app routing');
  assert.equal((await readState()).routing_active, true);
  assert.equal(f.net.actual.enabled, true);
  assert.ok(f.engine.appRoute, 'the app capture survived');

  await f.tools.stop_proxy({}, owner);
  assertRestoredOff(f.net.actual);
  assert.equal(f.engine.appRoute, null);
});

test('guardian-hosted app routing honours its duration and serves DIRECT afterwards', async t => {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  let offset = 0;
  const host = createPacHost({ port: 0, directory: STATE_DIR, now: () => Date.now() + offset });
  await host.start();
  t.after(() => host.stop());
  const net = fakeNetworksetup();
  const pac = createDaemonPacServer({ env: { PROXYFAN_PAC_HOST: 'guardian' }, log: () => {} });
  const fetchBody = async () => (await fetch(`http://127.0.0.1:${host.port}/proxy.pac`)).text();
  const routing = await applyPacRouting({ domains: ['*'], allowBroad: true, pacPort: host.port, proxyPort: 18083,
    pacServer: pac, durationSeconds: 1, run: net.run, select: async () => 'Fake' });
  assert.ok(appPac(await fetchBody(), 18083));

  // The guardian stops routing at the deadline even if the daemon never clears it.
  offset = Date.parse(routing.expires_at) + 1000 - Date.now();
  assert.equal(appPac(await fetchBody(), 18083), false);
  // The daemon also restores macOS settings when the lease ends.
  await new Promise(resolve => setTimeout(resolve, 1300));
  assert.equal((await readState()).routing_active, false);
  assertRestoredOff(net.actual);
});

test('a failed restore never leaves stale app routing aimed at the next proxy', async t => {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  const host = createPacHost({ port: 0, directory: STATE_DIR });
  await host.start();
  t.after(() => host.stop());
  await patchState({ daemon_proxy_port: 8080 });
  await applyPacRouting({ domains: ['*'], allowBroad: true, pacPort: host.port, proxyPort: 18083,
    pacServer: createDaemonPacServer({ env: { PROXYFAN_PAC_HOST: 'guardian' }, log: () => {} }),
    run: fakeNetworksetup().run, select: async () => 'Fake' });
  // stop_proxy records a stopped proxy; the routing could not be restored.
  await patchState({ proxy_port: null });
  const body = await (await fetch(`http://127.0.0.1:${host.port}/proxy.pac`)).text();
  assert.equal(body.includes('shExpMatch(host, "*")'), false, 'no fallback to the daemon port');
});
