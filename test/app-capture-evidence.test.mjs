// App-only capture evidence: scoping, attribution and resumable waits.
// Real tools, gateway and engine; networksetup and Simulator operations are
// fakes, and node --test provides a per-process temporary state directory.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createRequire } from 'node:module';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { WebSocketStore } from '../src/lib/websocket-store.mjs';

const { WebSocketServer } = createRequire(import.meta.url)('ws');

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'client-owner', task_id: 'task-a' };
const peer = { client_id: 'client-peer', task_id: 'task-b' };
const third = { client_id: 'client-third', task_id: 'task-c' };
const legacy = {};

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

function makeHarness(t) {
  const alive = new Set([owner.client_id, peer.client_id, third.client_id]);
  const engine = new ProxyEngine();
  const tools = makeTools({ engine, pacServer: new PacServer(), mode: 'daemon', run: fakeNetworksetup().run,
    select: async () => 'Fake', pacPort: 0, setTimer: () => 1, clearTimer: () => {},
    clientRegistry: { isAlive: id => alive.has(id), list: () => [] },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: appOps });
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
  });
  const settle = async () => {
    await Promise.all(engine.captureWork.values());
    await Promise.all(engine.flowPersistence?.values?.() ?? []);
  };
  return { engine, tools, settle };
}

async function fixture(t) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  const origin = http.createServer((req, res) => res.end(`origin ${req.url}`));
  const wss = new WebSocketServer({ server: origin });
  wss.on('connection', socket => socket.on('message', message => socket.send(`echo ${message}`)));
  await new Promise(resolve => origin.listen(0, '127.0.0.1', resolve));
  t.after(() => { wss.close(); origin.closeAllConnections(); origin.close(); });
  const get = (gatewayPort, urlPath) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: gatewayPort,
    path: `http://127.0.0.1:${origin.address().port}${urlPath}`, agent: false }, res => {
    let body = ''; res.on('data', chunk => { body += chunk; }); res.on('end', () => resolve({ status: res.statusCode, body }));
  }).on('error', reject));
  return { ...makeHarness(t), origin, get, makeHarness: () => makeHarness(t) };
}

// A raw proxy-form WebSocket upgrade through the gateway, as a PAC-routed app sends it.
async function webSocketThroughGateway(f, gatewayPort) {
  const socket = net.connect(gatewayPort, '127.0.0.1');
  await new Promise(resolve => socket.once('connect', resolve));
  const port = f.origin.address().port;
  socket.write(`GET http://127.0.0.1:${port}/chat HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\n`
    + 'Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n');
  const head = await new Promise(resolve => socket.once('data', data => resolve(data.toString().split('\r\n')[0])));
  assert.match(head, / 101 /);
  for (let attempt = 0; attempt < 100 && !f.engine.webSocketStore.connections.size; attempt++) await new Promise(resolve => setTimeout(resolve, 10));
  socket.destroy();
  await new Promise(resolve => setTimeout(resolve, 50));
}

test('the app-capture owner sees its own WebSocket connections; others see a hidden count', async t => {
  const f = await fixture(t);
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  await webSocketThroughGateway(f, started.port);

  const stored = [...f.engine.webSocketStore.connections.values()][0];
  assert.deepEqual([stored.owner_client, stored.owner_task, stored.device_udid, stored.attribution],
    [owner.client_id, owner.task_id, UDID, 'app']);
  const mine = await f.tools.list_websocket_connections({}, owner);
  assert.equal(mine.scope_applied, 'mine');
  assert.equal(mine.total, 1);
  assert.equal(mine.hidden_count, 0);
  const id = mine.connections[0].id;
  assert.equal(mine.connections[0].attribution, 'app');
  assert.equal((await f.tools.get_websocket_connection({ connection_id: id }, owner)).id, id);
  assert.equal((await f.tools.get_websocket_messages({ connection_id: id }, owner)).hidden_count, 0);
  assert.equal((await f.tools.plan_websocket_replay({ connection_id: id }, owner)).ok ?? true, true);

  const other = await f.tools.list_websocket_connections({}, peer);
  assert.equal(other.total, 0);
  assert.equal(other.hidden_count, 1);
  await assert.rejects(f.tools.get_websocket_connection({ connection_id: id }, peer), { code: 'CONNECTION_OUT_OF_SCOPE' });
  assert.equal((await f.tools.get_websocket_messages({ connection_id: id }, peer)).hidden_count, 1);

  // A peer's scoped clear keeps the owner's connection; the owner's own clear removes it.
  assert.equal((await f.tools.clear_session({}, peer)).websocket_connections_cleared, 0);
  assert.equal(f.engine.webSocketStore.connections.size, 1);
  assert.deepEqual([...f.engine.webSocketStore.connections.values()].map(c => c.owner_client), [owner.client_id]);
  assert.equal((await f.tools.clear_session({}, owner)).websocket_connections_cleared, 1);
  assert.equal(f.engine.webSocketStore.connections.size, 0);
});

test('WebSocket attribution survives snapshot export and import; old snapshots still import', () => {
  const store = new WebSocketStore();
  store.onRequest({ id: 'ws-1', url: 'ws://api.test/chat', method: 'GET', headers: {} },
    { owner_client: 'client-owner', owner_task: 'task-a', device_udid: UDID, attribution: 'app' });
  store.onRequest({ id: 'ws-2', url: 'ws://api.test/plain', method: 'GET', headers: {} });
  const snapshot = store.exportSnapshot();
  const copy = new WebSocketStore();
  copy.importSnapshot(snapshot);
  const pick = c => [c.owner_client, c.owner_task, c.device_udid, c.attribution];
  assert.deepEqual(pick(copy.connections.get('ws-1')), ['client-owner', 'task-a', UDID, 'app']);
  assert.deepEqual(pick(copy.connections.get('ws-2')), [null, null, null, 'unknown']);
  // A snapshot written before attribution existed has none of these fields.
  const old = structuredClone(snapshot);
  for (const c of old.connections) for (const key of ['owner_client', 'owner_task', 'device_udid', 'attribution']) delete c[key];
  const restored = new WebSocketStore();
  assert.equal(restored.importSnapshot(old).imported, 2);
  assert.deepEqual(pick(restored.connections.get('ws-1')), [null, null, null, 'unknown']);
});

test('default scope does not expose another agent\'s earlier app flows on the same Simulator', async t => {
  const f = await fixture(t);
  const a = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  await f.get(a.port, '/owner-secret'); await f.settle();
  const firstSession = f.engine.sessionId;
  const secret = (await f.tools.get_flows({}, owner)).flows[0];
  await f.tools.stop_proxy({}, owner);

  await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.other', port: 0, pac_port: 0 }, peer);
  const leaked = await f.tools.get_flows({ session_id: firstSession }, peer);
  assert.deepEqual(leaked.flows, []);
  assert.equal(leaked.hidden_count, 1);
  await assert.rejects(f.tools.get_flow_detail({ flow_id: secret.id, session_id: firstSession, body_mode: 'none' }, peer),
    { code: 'FLOW_OUT_OF_SCOPE' });
  // The owner still reads its own earlier evidence.
  assert.equal((await f.tools.get_flows({ session_id: firstSession }, owner)).flows.length, 1);
});

test('shared and joined app-capture evidence stays readable after the capture stops and the daemon restarts', async t => {
  const f = await fixture(t);
  // A capture started without a client identity (setup wizard) is shared.
  const shared = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, legacy);
  await f.get(shared.port, '/wizard'); await f.settle();
  const sharedSession = f.engine.sessionId;
  assert.equal((await f.tools.get_flows({}, owner)).flows.length, 1);
  await f.tools.stop_proxy({ force: true }, legacy);
  const afterShared = await f.tools.get_flows({ session_id: sharedSession }, owner);
  assert.equal(afterShared.flows.length, 1);
  assert.equal(afterShared.hidden_count, 0);

  // An owned capture that a peer joined.
  const owned = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.equal((await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app' }, peer)).reused, true);
  await f.get(owned.port, '/joined'); await f.settle();
  const ownedSession = f.engine.sessionId;
  assert.equal((await f.tools.get_flows({}, peer)).flows.length, 1);
  await f.tools.stop_proxy({ force: true }, owner);
  const joined = await f.tools.get_flows({ session_id: ownedSession }, peer);
  assert.equal(joined.flows.length, 1);
  assert.equal(joined.hidden_count, 0);
  // An agent that neither owned nor joined stays isolated.
  const stranger = await f.tools.get_flows({ session_id: ownedSession }, third);
  assert.equal(stranger.flows.length, 0);
  assert.equal(stranger.hidden_count, 1);

  // A fresh daemon (new engine and tools over the same store) keeps both.
  const restarted = f.makeHarness();
  assert.equal((await restarted.tools.get_flows({ session_id: sharedSession }, third)).flows.length, 1);
  assert.equal((await restarted.tools.get_flows({ session_id: ownedSession }, peer)).flows.length, 1);
  assert.equal((await restarted.tools.get_flows({ session_id: ownedSession }, third)).flows.length, 0);
});

test('wait_for_flow returns a resumable position on timeout and on a match', async t => {
  const f = await fixture(t);
  const started = await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  await f.get(started.port, '/first'); await f.settle();
  const timedOut = await f.tools.wait_for_flow({ url_contains: '/target', timeout_ms: 50 }, owner);
  assert.equal(timedOut.matched, false);
  assert.equal(typeof timedOut.next_cursor, 'string');
  // The target arrives while the agent is between calls.
  await f.get(started.port, '/target'); await f.settle();
  const found = await f.tools.wait_for_flow({ url_contains: '/target', timeout_ms: 300, cursor: timedOut.next_cursor }, owner);
  assert.equal(found.matched, true);
  assert.equal(typeof found.next_cursor, 'string');

  // Two flows land on the same page; resuming after the first match sees the second.
  await f.get(started.port, '/page-a'); await f.get(started.port, '/page-b'); await f.settle();
  const firstOnPage = await f.tools.wait_for_flow({ url_contains: '/page-', timeout_ms: 300, cursor: found.next_cursor }, owner);
  assert.equal(firstOnPage.matched, true);
  assert.match(firstOnPage.flow.url, /\/page-a$/);
  const secondOnPage = await f.tools.wait_for_flow({ url_contains: '/page-', timeout_ms: 300, cursor: firstOnPage.next_cursor }, owner);
  assert.equal(secondOnPage.matched, true);
  assert.match(secondOnPage.flow.url, /\/page-b$/);

  // Without a position the wait still starts from now.
  const fromNow = await f.tools.wait_for_flow({ url_contains: '/page-', timeout_ms: 50 }, owner);
  assert.equal(fromNow.matched, false);
});

test('test_rule agrees with the live matcher for mine-scoped mocks on the active app capture', async t => {
  const f = await fixture(t);
  await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  const url = `http://127.0.0.1:${f.origin.address().port}/mocked`;
  const rule = await f.tools.mock_json_response({ url, method: 'GET', json: { ok: true }, match_scope: 'mine' }, owner);
  const dry = await f.tools.test_rule({ rule_id: rule.rule_id, request: { url, method: 'GET', device_udid: UDID } }, owner);
  assert.equal(dry.matched, true);
  const peerRule = await f.tools.mock_json_response({ url, method: 'GET', json: { ok: false }, match_scope: 'mine', rule_id: 'peer-mine' }, peer);
  const peerDry = await f.tools.test_rule({ rule_id: peerRule.rule_id, request: { url, method: 'GET', device_udid: UDID } }, peer);
  assert.equal(peerDry.matched, false);
});
