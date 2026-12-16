import test from 'node:test';
import assert from 'node:assert/strict';
import { CaptureLease, rememberCaptureLease } from '../src/lib/capture-lease.mjs';

test('a bridge remembers only its own explicitly acquired lease and never retries mutations', async () => {
  const calls = [];
  const bridge = rememberCaptureLease(async (tool, args) => {
    calls.push({ tool, args });
    return tool === 'acquire_capture_lease' ? { capture_lease_id: 'local-lease' } : {};
  });
  await bridge('acquire_capture_lease', { task_id: 'task' });
  await bridge('mock_json_response', { rule_id: 'task-fixture' });
  await bridge('resolve_breakpoint', { breakpoint_id: 'pause' });
  await bridge('get_flows', {});
  await bridge('release_capture_lease', {});
  await bridge('stop_proxy', {});
  assert.equal(calls[1].args.capture_lease_id, 'local-lease');
  assert.equal(calls[2].args.capture_lease_id, 'local-lease');
  assert.equal(calls[3].args.capture_lease_id, undefined);
  assert.equal(calls[4].args.capture_lease_id, 'local-lease');
  assert.equal(calls[5].args.capture_lease_id, undefined);
  let failures = 0;
  await assert.rejects(rememberCaptureLease(async () => { failures += 1; throw new Error('ambiguous'); })('stop_proxy', {}));
  assert.equal(failures, 1);
});

const tempLeaseStore = async (t) => {
  const { promises: fs } = await import('node:fs');
  const os = await import('node:os'), path = await import('node:path');
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-lease-adopt-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  return directory;
};
const presence = (records) => ({ list: () => Object.keys(records).map(client_id => ({ client_id })),
  isAlive: id => records[id] === true });

for (const [label, records] of [['lost presence', { 'client-old-1': false, 'client-new-1': true }],
  ['no presence after a daemon restart', { 'client-new-1': true }]]) {
  test(`acquire adopts a lease by token from a client with ${label}`, async (t) => {
    const directory = await tempLeaseStore(t), adopted = [], events = [];
    const lease = new CaptureLease({ directory, read: async () => null, registry: presence({ 'client-old-1': true, 'client-new-1': true }),
      recordEvent: async (name, data) => events.push({ name, data }), onAdopted: item => adopted.push(item) });
    const first = await lease.acquire({ task_id: 'task' }, { client_id: 'client-old-1' });
    await lease.trackResource(first.capture_lease_id, { kind: 'rule', id: 'task-mock', revision: 'r1' });
    lease.registry = presence(records);
    const result = await lease.acquire({ task_id: 'task', capture_lease_id: first.capture_lease_id }, { client_id: 'client-new-1' });
    assert.equal(result.status, 'adopted');
    assert.equal(result.capture_lease_id, first.capture_lease_id);
    assert.equal(result.lease_status.owned_resource_count, 1);
    assert.deepEqual(adopted, [{ lease_id: first.capture_lease_id, task_id: 'task', from_client_id: 'client-old-1', to_client_id: 'client-new-1' }]);
    assert.deepEqual(Object.values(lease.snapshot.leases).map(l => l.client_id), ['client-new-1']);
    assert.equal(lease.snapshot.orphaned_resources.length, 0);
    assert.ok(events.some(e => e.name === 'lease_adopted'));
    // The adopter now owns the resource; nobody else sees CAPTURE_OWNED for it as the caller.
    assert.equal((await lease.assert(first.capture_lease_id, { client_id: 'client-new-1' }, [{ kind: 'rule', id: 'task-mock' }])).lease_id, first.capture_lease_id);
  });
}

test('acquire with a live holder token is refused with CAPTURE_OWNED and changes nothing', async (t) => {
  const directory = await tempLeaseStore(t), adopted = [];
  const lease = new CaptureLease({ directory, read: async () => null, recordEvent: async () => {},
    registry: presence({ 'client-old-1': true, 'client-new-1': true }), onAdopted: item => adopted.push(item) });
  const first = await lease.acquire({ task_id: 'task' }, { client_id: 'client-old-1' });
  await assert.rejects(lease.acquire({ task_id: 'task', capture_lease_id: first.capture_lease_id }, { client_id: 'client-new-1' }),
    { code: 'CAPTURE_OWNED' });
  assert.deepEqual(adopted, []);
  assert.deepEqual(Object.values(lease.snapshot.leases).map(l => l.client_id), ['client-old-1']);
});

test('a lease orphaned by a presence sweep can still be taken back by its token', async (t) => {
  const directory = await tempLeaseStore(t), adopted = [];
  const lease = new CaptureLease({ directory, read: async () => null, recordEvent: async () => {},
    registry: presence({ 'client-old-1': true, 'client-new-1': true }), onAdopted: item => adopted.push(item) });
  const first = await lease.acquire({ task_id: 'task' }, { client_id: 'client-old-1' });
  await lease.trackResource(first.capture_lease_id, { kind: 'rule', id: 'task-mock', revision: 'r1' });
  lease.registry = presence({ 'client-old-1': false, 'client-new-1': true });
  await lease.summary(); // the presence sweep orphans the lease
  assert.equal(Object.keys(lease.snapshot.leases).length, 0);
  assert.equal(lease.snapshot.orphaned_resources.length, 1);
  assert.equal((await lease.summary({ client_id: 'client-old-1' })).orphaned_resources[0].last_lease_id, undefined, 'the token is never listed');
  const result = await lease.acquire({ task_id: 'task', capture_lease_id: first.capture_lease_id }, { client_id: 'client-new-1' });
  assert.equal(result.status, 'adopted');
  assert.equal(result.capture_lease_id, first.capture_lease_id);
  assert.equal(result.lease_status.owned_resource_count, 1);
  assert.equal(lease.snapshot.orphaned_resources.length, 0);
  assert.deepEqual(adopted, [{ lease_id: first.capture_lease_id, task_id: 'task', from_client_id: 'client-old-1', to_client_id: 'client-new-1' }]);
  // A wrong task or a second use of the same token adopts nothing.
  const again = await lease.acquire({ task_id: 'other', capture_lease_id: first.capture_lease_id }, { client_id: 'client-new-1' });
  assert.equal(again.status, 'acquired');
  assert.notEqual(again.capture_lease_id, first.capture_lease_id);
});

test('an explicitly released lease cannot be taken back by its token', async (t) => {
  const directory = await tempLeaseStore(t), adopted = [];
  const lease = new CaptureLease({ directory, read: async () => null, recordEvent: async () => {},
    registry: presence({ 'client-old-1': true, 'client-new-1': true }), onAdopted: item => adopted.push(item) });
  const first = await lease.acquire({ task_id: 'task' }, { client_id: 'client-old-1' });
  await lease.trackResource(first.capture_lease_id, { kind: 'rule', id: 'task-mock', revision: 'r1' });
  await lease.release({ task_id: 'task' }, { client_id: 'client-old-1' });
  const result = await lease.acquire({ task_id: 'task', capture_lease_id: first.capture_lease_id }, { client_id: 'client-new-1' });
  assert.equal(result.status, 'acquired');
  assert.equal(result.lease_status.owned_resource_count, 0);
  assert.equal(lease.snapshot.orphaned_resources.length, 1);
  assert.deepEqual(adopted, []);
});

test('a bridge remembers one lease per task and attaches it by task_id', async () => {
  const calls = [];
  const bridge = rememberCaptureLease(async (tool, args) => {
    calls.push({ tool, args });
    return tool === 'acquire_capture_lease' ? { capture_lease_id: `lease-${args.task_id}`, task_id: args.task_id } : {};
  });
  await bridge('acquire_capture_lease', { task_id: 'a' });
  await bridge('mock_json_response', { rule_id: 'a-1' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-a', 'the only lease is the fallback');
  await bridge('acquire_capture_lease', { task_id: 'b' });
  assert.equal(calls.at(-1).args.capture_lease_id, undefined, 'a new task never borrows another task lease');
  await bridge('mock_json_response', { rule_id: 'a-2', task_id: 'a' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-a');
  await bridge('mock_json_response', { rule_id: 'b-1', task_id: 'b' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-b');
  await bridge('mock_json_response', { rule_id: 'x-1' });
  assert.equal(calls.at(-1).args.capture_lease_id, undefined, 'ambiguous without task_id');
  await bridge('acquire_capture_lease', { task_id: 'a' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-a', 'renewal keeps its own token');
  await bridge('release_capture_lease', { task_id: 'b' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-b');
  await bridge('mock_json_response', { rule_id: 'a-3' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-a', 'one task remains');
});

test('finishing a task by its token forgets that task lease only', async () => {
  const calls = [];
  const bridge = rememberCaptureLease(async (tool, args) => {
    calls.push({ tool, args });
    if (tool === 'acquire_capture_lease') return { capture_lease_id: `lease-${args.task_id}`, task_id: args.task_id };
    return tool === 'finish_capture_task' ? { lease_released: true } : {};
  });
  await bridge('acquire_capture_lease', { task_id: 'a' });
  await bridge('acquire_capture_lease', { task_id: 'b' });
  await bridge('finish_capture_task', { capture_lease_id: 'lease-a' });
  await bridge('mock_json_response', { rule_id: 'b-1' });
  assert.equal(calls.at(-1).args.capture_lease_id, 'lease-b');
});
