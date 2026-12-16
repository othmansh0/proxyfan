// Breakpoint reads honour scope: lists default to the caller's own pauses and
// report hidden_count; lookups and resolution by ID always work. Real tools and
// breakpoint manager; no proxy is started and nothing touches networking.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { BreakpointManager } from '../src/lib/breakpoints.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { MCP_TOOLS, successToolResult } from '../src/lib/mcp-contract.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const me = { client_id: 'client-me', task_id: 'task-a' };
const peer = { client_id: 'client-peer', task_id: 'task-b' };

function fixture(t) {
  let seq = 0;
  const breakpoints = new BreakpointManager({ defaultTimeoutMs: 60_000, maxTimeoutMs: 120_000, idFactory: () => `bp-${++seq}` });
  const engine = new ProxyEngine({ breakpointManager: breakpoints });
  const tools = makeTools({ engine, pacServer: new PacServer(), mode: 'daemon', run: async () => { throw new Error('no commands in this test'); },
    select: async () => 'Fake', pacPort: 0, setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => true, list: () => [] } });
  const pauses = [];
  const pause = (ruleId, owner) => {
    const done = breakpoints.pause({ ruleId, direction: 'request', owner,
      message: { id: `req-${ruleId}`, method: 'GET', url: `https://api.example.test/${ruleId}`, protocol: 'https', httpVersion: '1.1', headers: {} } });
    pauses.push(done);
    return done;
  };
  t.after(async () => {
    breakpoints.closeAll();
    await Promise.allSettled(pauses);
    await tools[INTERNAL_ROUTING_CONTROL].stop();
  });
  return { tools, breakpoints, pause };
}

const ids = list => list.map(b => b.id);

test('list_pending_breakpoints defaults to the caller\'s pauses and counts the hidden ones', async t => {
  const f = fixture(t);
  f.pause('mine-rule', me);
  f.pause('peer-rule', peer);
  const listed = await f.tools.list_pending_breakpoints({}, me);
  assert.deepEqual(ids(listed.breakpoints), ['bp-1']);
  assert.equal(listed.breakpoints[0].mine, true);
  assert.equal(listed.scope_applied, 'mine');
  assert.equal(listed.hidden_count, 1);
  // status stays global, so a hidden pause never looks like nothing is paused.
  assert.equal(listed.status.pending_count, 2);
});

test('scope: all shows every pause with a mine flag and never a peer\'s client id', async t => {
  const f = fixture(t);
  f.pause('mine-rule', me);
  f.pause('peer-rule', peer);
  const listed = await f.tools.list_pending_breakpoints({ scope: 'all' }, me);
  assert.deepEqual(listed.breakpoints.map(b => [b.id, b.mine]), [['bp-1', true], ['bp-2', false]]);
  assert.equal(listed.scope_applied, 'all');
  assert.equal(listed.hidden_count, 0);
  assert.doesNotMatch(JSON.stringify(listed), /client-peer|task-b/);
  assert.deepEqual(listed.breakpoints[1].owner, { mine: false });
  const schema = MCP_TOOLS.find(tool => tool.name === 'list_pending_breakpoints').outputSchema;
  assert.equal(schema.safeParse(successToolResult('list_pending_breakpoints', {}, listed).structuredContent).success, true);
});

test('a legacy client without identity sees every pause', async t => {
  const f = fixture(t);
  f.pause('mine-rule', me);
  f.pause('peer-rule', peer);
  const listed = await f.tools.list_pending_breakpoints({}, {});
  assert.deepEqual(ids(listed.breakpoints), ['bp-1', 'bp-2']);
  assert.equal(listed.scope_applied, 'all');
  assert.equal(listed.hidden_count, 0);
});

test('an unowned pause (legacy rule, unattributed flow) stays visible to everyone', async t => {
  const f = fixture(t);
  f.pause('legacy-rule', null);
  f.pause('peer-rule', peer);
  const listed = await f.tools.list_pending_breakpoints({}, me);
  assert.deepEqual(ids(listed.breakpoints), ['bp-1']);
  assert.equal(listed.breakpoints[0].mine, false);
  assert.equal(listed.breakpoints[0].owner, null);
  assert.equal(listed.hidden_count, 1);
});

test('get_pending_breakpoint returns a peer\'s pause by ID with mine: false, and any agent may resolve it', async t => {
  const f = fixture(t);
  const done = f.pause('peer-rule', peer);
  const got = await f.tools.get_pending_breakpoint({ breakpoint_id: 'bp-1' }, me);
  assert.equal(got.breakpoint.id, 'bp-1');
  assert.equal(got.breakpoint.mine, false);
  assert.doesNotMatch(JSON.stringify(got), /client-peer/);
  const own = await f.tools.get_pending_breakpoint({ breakpoint_id: 'bp-1' }, peer);
  assert.equal(own.breakpoint.mine, true);
  const schema = MCP_TOOLS.find(tool => tool.name === 'get_pending_breakpoint').outputSchema;
  assert.equal(schema.safeParse(successToolResult('get_pending_breakpoint', {}, got).structuredContent).success, true);
  const resolved = await f.tools.resolve_breakpoint({ breakpoint_id: 'bp-1', action: 'continue' }, me);
  assert.equal(resolved.status, 'resolved');
  await done;
});

test('get_breakpoint_history filters by scope and applies limit after filtering', async t => {
  const f = fixture(t);
  for (const owner of [me, peer, peer, me, peer, me]) f.pause(owner === me ? 'r-mine' : 'r-other', owner);
  for (let id = 1; id <= 6; id++) f.breakpoints.resolve(`bp-${id}`, { action: 'continue' });
  const mine = await f.tools.get_breakpoint_history({ limit: 2 }, me);
  assert.deepEqual(ids(mine.history), ['bp-4', 'bp-6']);
  assert.ok(mine.history.every(h => h.mine === true));
  assert.equal(mine.scope_applied, 'mine');
  assert.equal(mine.hidden_count, 3);
  const all = await f.tools.get_breakpoint_history({ limit: 2, scope: 'all' }, me);
  assert.deepEqual(all.history.map(h => [h.id, h.mine]), [['bp-5', false], ['bp-6', true]]);
  assert.doesNotMatch(JSON.stringify(all), /client-peer/);
  const schema = MCP_TOOLS.find(tool => tool.name === 'get_breakpoint_history').outputSchema;
  assert.equal(schema.safeParse(successToolResult('get_breakpoint_history', {}, all).structuredContent).success, true);
});

test('the breakpoint list tools accept scope in their input schemas', () => {
  for (const name of ['list_pending_breakpoints', 'get_breakpoint_history']) {
    const definition = MCP_TOOLS.find(tool => tool.name === name);
    assert.equal(definition.inputSchema.scope.safeParse('all').success, true, name);
    assert.equal(definition.inputSchema.scope.safeParse('everyone').success, false, name);
    assert.match(definition.description, /hidden_count/);
  }
});
