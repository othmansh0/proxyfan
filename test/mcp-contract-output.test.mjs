import test from 'node:test';
import assert from 'node:assert/strict';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { MCP_TOOLS, registerMcpTools, successToolResult } from '../src/lib/mcp-contract.mjs';

// A committed mutation must never come back as an error because its result
// could not be built or did not match the declared output schema.
const schemaOf = name => MCP_TOOLS.find(t => t.name === name).outputSchema;
const valid = (name, data) => schemaOf(name).safeParse(successToolResult(name, {}, data).structuredContent).success;

const claim = { claim_id: 'claim-1', client_id: 'client-a', task_id: 'task', domains: ['a.test'],
  expires_at: '2099-01-01T00:00:00Z', state: 'active', mine: true };
const leaseStatus = { active: true, task_id: 'task', expires_at: '2099-01-01T00:00:00Z', owned_resource_count: 0,
  other_lease_count: 0, orphaned_resource_count: 0, orphaned_resources: [] };
const routing = { status: 'routing_on', claim, routing_union: ['a.test'],
  routing_status: { active: true, network_service: 'Wi-Fi', union_domains: ['a.test'], claims: [claim], last_change: null } };
const SAMPLES = {
  set_proxy_routing: routing,
  clear_proxy_routing: { status: 'routing_off', claim: null, routing_union: [], removed_claims: [claim] },
  start_proxy: { running: true, routing },
  enable_ssl_proxying: { hosts: ['a.test'], routing },
  acquire_capture_lease: { status: 'acquired', capture_lease_id: '68b5c887-19e6-48fd-856b-7d1da62e6816', task_id: 'task',
    expires_at: '2099-01-01T00:00:00Z', lease_status: leaseStatus },
  release_capture_lease: { status: 'released', task_id: 'task', capture_continues: true, lease_status: leaseStatus },
  finish_capture_task: { status: 'finished', task_id: 'task', removed: [], retained: [], kept: [], orphaned: [],
    lease_status: leaseStatus, lease_released: true, capture_continues: true, evidence_preserved: true },
  start_app_capture: { status: 'capturing_app', port: 8899,
    scope: { mode: 'app', bundle_id: 'com.example.demo', device_id: 'SIM-1', mac_keychain_changed: false } },
  stop_app_capture: { status: 'app_capture_stopped', proxy_running: true, proxy_stopped: false, proxy_kept_reason: null, routing: {} },
};

test('mutating tool samples, and samples with an unknown key, match their output schema', () => {
  for (const [name, sample] of Object.entries(SAMPLES)) {
    assert.equal(MCP_TOOLS.find(t => t.name === name).annotations.readOnlyHint, false, name);
    assert.equal(valid(name, sample), true, `${name} sample`);
    assert.equal(valid(name, { ...sample, added_later: { nested: null } }), true, `${name} unknown key`);
  }
  assert.equal(valid('acquire_capture_lease', { ...SAMPLES.acquire_capture_lease, status: 'adopted' }), true);
});

test('routing results accept a claim state and claim fields added later', () => {
  const later = { ...claim, state: 'paused', paused_by: null };
  for (const name of ['set_proxy_routing', 'clear_proxy_routing']) {
    assert.equal(valid(name, { claim: later, routing_union: [], removed_other_claims: [later],
      routing_status: { ...routing.routing_status, claims: [later] } }), true, name);
  }
  assert.equal(valid('start_proxy', { routing: { claim: later } }), true);
  assert.equal(valid('enable_ssl_proxying', { routing: { claim: later } }), true);
  // Type errors are still reported.
  assert.equal(valid('set_proxy_routing', { routing_union: [42] }), false);
  assert.equal(valid('get_proxy_status', { routing_claims: [{ ...claim, mine: 'yes' }] }), false);
});

function harness(value) {
  const callbacks = new Map(), logs = [];
  registerMcpTools({ registerTool: (name, _options, callback) => callbacks.set(name, callback),
    sendLoggingMessage: async (message) => { logs.push(message.data); } }, async () => value);
  return { call: (name, args = {}) => callbacks.get(name)(args, {}), logs };
}
const assertCompleted = (name, result, logs, event) => {
  assert.equal(result.isError, undefined, name);
  assert.deepEqual(result.structuredContent.data, { completed: true, result_unavailable: true });
  assert.equal(result.structuredContent.ok, true);
  assert.ok(result.structuredContent.warnings.length > 0);
  assert.equal(schemaOf(name).safeParse(result.structuredContent).success, true, name);
  assert.ok(logs.some(item => item.event === event && item.tool === name), JSON.stringify(logs));
};

test('a committed mutation whose result cannot be built still reports completion', async () => {
  const value = { status: 'capturing_app', get boom() { throw new Error('redaction failed'); } };
  const { call, logs } = harness(value);
  assertCompleted('start_app_capture', await call('start_app_capture'), logs, 'result_unavailable');
});

test('a committed mutation whose result mismatches its output schema still reports completion', async () => {
  const { call, logs } = harness({ status: 'capturing_app', port: 'not-a-port' });
  assertCompleted('start_app_capture', await call('start_app_capture'), logs, 'output_schema_mismatch');
});

test('a read-only result is returned unchanged even when it mismatches', async () => {
  const { call } = harness({ running: 'yes' });
  const result = await call('get_proxy_status');
  assert.equal(result.structuredContent.data.running, 'yes');
});

test('the MCP SDK returns a non-error result for a committed mutation with an unexpected shape', async (t) => {
  const mcp = new McpServer({ name: 'output-test', version: '1' }, { capabilities: { tools: {}, logging: {} } });
  registerMcpTools(mcp, async () => ({ status: 'capturing_app', port: 'not-a-port' }));
  const client = new Client({ name: 'output-client', version: '1' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([mcp.connect(serverTransport), client.connect(clientTransport)]);
  t.after(async () => { await client.close(); await mcp.close(); });
  await client.listTools(); // The client then validates results against the listed output schema too.
  const result = await client.callTool({ name: 'start_app_capture', arguments: { bundle_id: 'com.example.demo', udid: '00000000-0000-0000-0000-000000000001' } });
  assert.equal(result.isError, undefined, JSON.stringify(result));
  assert.equal(result.structuredContent.data.completed, true);
});
