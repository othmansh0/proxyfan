// Evidence follow-ups: retention confirmation and scoped clears for app-only
// capture flows, and wait_for_flow anchoring and pending-response edge cases.
// Engine and session store are real; no proxy, network or Simulator is used,
// and node --test provides a per-process temporary state directory.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeTools } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'ev-owner', task_id: 'task-o' };
const joiner = { client_id: 'ev-joiner', task_id: 'task-j' };

const request = (id, host = 'api.example') => ({ method: 'GET', url: `https://${host}/${id}`, hostname: host });

async function fixture(t, sessionId, flows = []) {
  const engine = new ProxyEngine({ sessionId });
  await engine.sessionStore.createSession({ id: engine.sessionId });
  t.after(() => engine.sessionStore.close());
  const add = async flow => {
    const result = await engine.sessionStore.appendFlow({ sessionId: engine.sessionId, flow: { request: request(flow.id), ...flow } });
    engine.flows.set(flow.id, result.flow); engine.flowOrder.push(flow.id);
    return result.flow;
  };
  for (const flow of flows) await add(flow);
  const tools = makeTools({ engine, pacServer: new PacServer() });
  return { engine, tools, add };
}

// The joiner's own flow, the owner's app-capture flow the joiner joined, and a shared (setup wizard) app flow.
const appFlows = [
  { id: 'joiner-own', owner_client: joiner.client_id, owner_task: joiner.task_id, attribution: 'claim' },
  { id: 'owner-app', owner_client: owner.client_id, owner_task: owner.task_id, device_udid: UDID, attribution: 'app' },
  { id: 'shared-app', owner_client: null, owner_task: null, device_udid: UDID, attribution: 'app' },
];
const join = engine => engine.sessionStore.recordAppCaptureParticipant({ client_id: joiner.client_id,
  owner_client: owner.client_id, owner_task: owner.task_id, device_udid: UDID });

test('item 1: retention on joined or shared app flows needs confirm_shared', async t => {
  const f = await fixture(t, 'ev-retention', appFlows);
  await join(f.engine);
  // Reads still include the joined and shared app flows.
  assert.deepEqual((await f.tools.get_flows({}, joiner)).flows.map(x => x.id).sort(), ['joiner-own', 'owner-app', 'shared-app']);
  await assert.rejects(f.tools.update_capture_session({ retention: { max_flows: 1 } }, joiner), { code: 'CONFIRM_SHARED_REQUIRED' });
  await assert.rejects(f.tools.update_capture_session({ retention: { max_flows: 1 }, scope: 'all' }, joiner), { code: 'CONFIRM_SHARED_REQUIRED' });
  assert.equal((await f.tools.get_flows({ scope: 'all' }, joiner)).flows.length, 3);
  // Renaming needs no confirmation.
  assert.equal((await f.tools.update_capture_session({ name: 'renamed' }, joiner)).status, 'updated');
  const confirmed = await f.tools.update_capture_session({ retention: { max_flows: 1 }, scope: 'all', confirm_shared: true }, joiner);
  assert.equal(confirmed.removed_count, 2);
});

test('item 1: a shared app flow alone also needs confirm_shared for retention', async t => {
  const f = await fixture(t, 'ev-retention-shared', [appFlows[0], appFlows[2]]);
  await assert.rejects(f.tools.update_capture_session({ retention: { max_flows: 1 } }, joiner), { code: 'CONFIRM_SHARED_REQUIRED' });
});

test('item 1: retention on only the caller\'s own flows needs no confirmation', async t => {
  const f = await fixture(t, 'ev-retention-own', [appFlows[0], { ...appFlows[0], id: 'joiner-own-2' }]);
  const result = await f.tools.update_capture_session({ retention: { max_flows: 1 } }, joiner);
  assert.equal(result.removed_count, 1); assert.equal(result.kept_other_clients_count, 0);
});

test('item 2: a joiner\'s default clear keeps the owner\'s and shared app flows', async t => {
  const f = await fixture(t, 'ev-clear', appFlows);
  await join(f.engine);
  f.engine.webSocketStore.onRequest({ id: 'ws-owner', url: 'ws://api.example/chat', method: 'GET', headers: {} },
    { owner_client: owner.client_id, owner_task: owner.task_id, device_udid: UDID, attribution: 'app' });
  f.engine.webSocketStore.onRequest({ id: 'ws-shared', url: 'ws://api.example/chat', method: 'GET', headers: {} },
    { owner_client: null, owner_task: null, device_udid: UDID, attribution: 'app' });
  const cleared = await f.tools.clear_session({}, joiner);
  assert.equal(cleared.removed_count, 1);
  assert.equal(cleared.kept_other_clients_count, 2);
  assert.equal(cleared.websocket_connections_cleared, 0);
  assert.deepEqual((await f.tools.get_flows({ scope: 'all' }, joiner)).flows.map(x => x.id).sort(), ['owner-app', 'shared-app']);
  assert.deepEqual([...f.engine.webSocketStore.connections.keys()].sort(), ['ws-owner', 'ws-shared']);
  // The joiner still reads them; shared wipes need scope: all and confirm_shared.
  assert.equal((await f.tools.get_flows({}, joiner)).flows.length, 2);
  await assert.rejects(f.tools.clear_session({ scope: 'all' }, joiner), { code: 'CONFIRM_SHARED_REQUIRED' });
  // The owner's default clear removes its own app flows, not the shared one.
  const ownerClear = await f.tools.clear_session({}, owner);
  assert.equal(ownerClear.removed_count, 1); assert.equal(ownerClear.websocket_connections_cleared, 1);
  assert.deepEqual((await f.tools.get_flows({ scope: 'all' }, owner)).flows.map(x => x.id), ['shared-app']);
  const all = await f.tools.clear_session({ scope: 'all', confirm_shared: true }, joiner);
  assert.equal(all.removed_count, 1); assert.equal(all.websocket_connections_cleared, 1);
});

test('item 2: any identified agent\'s default clear keeps shared app flows', async t => {
  const f = await fixture(t, 'ev-clear-shared', [appFlows[2]]);
  const cleared = await f.tools.clear_session({}, { client_id: 'ev-stranger' });
  assert.equal(cleared.removed_count, 0);
  assert.deepEqual((await f.tools.get_flows({ scope: 'all' })).flows.map(x => x.id), ['shared-app']);
});

test('item 3: wait_for_flow without a cursor waits for an unsaved latest flow instead of failing', async t => {
  const f = await fixture(t, 'ev-wait-anchor', [{ id: 'saved', owner_client: joiner.client_id, attribution: 'claim' }]);
  // A flow the engine recorded whose save is still in flight.
  f.engine.flowOrder.push('unsaved');
  let release;
  const saved = new Promise(resolve => { release = resolve; }).then(() => f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId,
    flow: { id: 'unsaved', owner_client: joiner.client_id, attribution: 'claim', request: request('unsaved') } }));
  f.engine.flowPersistence.set('unsaved', saved);
  saved.finally(() => f.engine.flowPersistence.delete('unsaved'));
  const waiting = f.tools.wait_for_flow({ timeout_ms: 2000 }, joiner);
  setTimeout(release, 30);
  setTimeout(() => f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId,
    flow: { id: 'new', owner_client: joiner.client_id, attribution: 'claim', request: request('new') } }), 300);
  const result = await waiting;
  assert.equal(result.matched, true);
  assert.equal(result.flow.id, 'new');
});

test('item 3: wait_for_flow without a cursor on an archived session anchors at its end', async t => {
  const f = await fixture(t, 'ev-wait-active', [{ id: 'active-1', owner_client: joiner.client_id, attribution: 'claim' }]);
  await f.engine.sessionStore.createSession({ id: 'ev-wait-archive' });
  await f.engine.sessionStore.appendFlow({ sessionId: 'ev-wait-archive', flow: { id: 'archived-1', owner_client: joiner.client_id, attribution: 'claim', request: request('a1') } });
  const result = await f.tools.wait_for_flow({ session_id: 'ev-wait-archive', timeout_ms: 0 }, joiner);
  assert.equal(result.matched, false);
  assert.ok(result.next_cursor);
  await f.engine.sessionStore.appendFlow({ sessionId: 'ev-wait-archive', flow: { id: 'archived-2', owner_client: joiner.client_id, attribution: 'claim', request: request('a2') } });
  assert.equal((await f.tools.wait_for_flow({ session_id: 'ev-wait-archive', cursor: result.next_cursor, timeout_ms: 0 }, joiner)).flow.id, 'archived-2');
});

for (const [label, filter] of [
  ['status_min and url_regex', { status_min: 200, url_regex: 'pending' }],
  ['status_filter and host_regex', { status_filter: 200, host_regex: '^pending\\.test$' }],
]) {
  // A later, complete flow that fails only the regex moves the scan past the pending one.
  const laterFlow = { id: 'other-done', owner_client: joiner.client_id, attribution: 'claim', request: request('other', 'other.test'), response: { statusCode: 200 } };
  test(`item 3: wait_for_flow with ${label} returns a flow whose response arrives during the wait`, async t => {
    const f = await fixture(t, `ev-wait-pending-${label.length}`);
    const cursor = (await f.tools.wait_for_flow({ timeout_ms: 0 }, joiner)).next_cursor;
    await f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId,
      flow: { id: 'pending', owner_client: joiner.client_id, attribution: 'claim', request: request('pending', 'pending.test') } });
    await f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId, flow: laterFlow });
    const waiting = f.tools.wait_for_flow({ cursor, timeout_ms: 2000, ...filter }, joiner);
    setTimeout(() => f.engine.sessionStore.updateFlow({ sessionId: f.engine.sessionId, flowId: 'pending',
      patch: { response: { statusCode: 200 } } }), 300);
    const result = await waiting;
    assert.equal(result.matched, true);
    assert.equal(result.flow.id, 'pending');
  });

  test(`item 3: wait_for_flow with ${label} resumes before a flow still waiting for its response`, async t => {
    const f = await fixture(t, `ev-wait-resume-${label.length}`);
    const cursor = (await f.tools.wait_for_flow({ timeout_ms: 0 }, joiner)).next_cursor;
    await f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId,
      flow: { id: 'pending', owner_client: joiner.client_id, attribution: 'claim', request: request('pending', 'pending.test') } });
    await f.engine.sessionStore.appendFlow({ sessionId: f.engine.sessionId, flow: laterFlow });
    const first = await f.tools.wait_for_flow({ cursor, timeout_ms: 50, ...filter }, joiner);
    assert.equal(first.matched, false);
    await f.engine.sessionStore.updateFlow({ sessionId: f.engine.sessionId, flowId: 'pending', patch: { response: { statusCode: 200 } } });
    const second = await f.tools.wait_for_flow({ cursor: first.next_cursor, timeout_ms: 0, ...filter }, joiner);
    assert.equal(second.matched, true);
    assert.equal(second.flow.id, 'pending');
  });
}
