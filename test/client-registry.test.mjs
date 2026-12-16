import test from 'node:test';
import assert from 'node:assert/strict';
import { createClientRegistry } from '../src/lib/client-registry.mjs';

test('presence grace, threshold, one loss per absence, revival and legacy exclusion', async () => {
  let now = 0; const lost = [];
  const registry = createClientRegistry({ now: () => now, intervalMs: 10, missedBeats: 3,
    startupGraceMs: 100, onPresenceLost: c => lost.push(c) });
  registry.touch({ client_id: 'client-a', task_id: 'private' });
  registry.touch({ client_id: 'legacy' });
  now = 50; await registry.sweep(); assert.equal(lost.length, 0);
  // During the startup grace a client that is not yet lost still counts as alive.
  assert.equal(registry.isAlive('client-a'), true);
  now = 101; await registry.sweep(); await registry.sweep(); assert.equal(lost.length, 1);
  registry.touch({ client_id: 'client-a' }); assert.equal(registry.isAlive('client-a'), true);
  now = 132; await registry.sweep(); assert.equal(lost.length, 2);
  assert.equal(registry.list().length, 1);
});

test('registry is bounded and evicts stale oldest before live clients', () => {
  let now = 0;
  const registry = createClientRegistry({ now: () => now, intervalMs: 10, missedBeats: 3 });
  for (let i = 0; i < 512; i++) registry.touch({ client_id: `client-${i}` });
  now = 40; registry.touch({ client_id: 'client-0' });
  registry.touch({ client_id: 'new-client' });
  assert.equal(registry.list().length, 512);
  assert.equal(registry.isAlive('client-0'), true);
  assert.ok(!registry.list().some(c => c.client_id === 'client-1'));
});

test('presence survives a Mac sleep: a late sweep opens a resume grace instead of declaring everyone lost', async () => {
  let now = 0; const lost = [];
  const registry = createClientRegistry({ now: () => now, intervalMs: 30000, missedBeats: 3, sweepIntervalMs: 15000,
    startupGraceMs: 0, onPresenceLost: c => lost.push(c.client_id) });
  registry.touch({ client_id: 'client-a' }); registry.touch({ client_id: 'client-b' });
  for (now = 15000; now <= 60000; now += 15000) await registry.sweep();
  now = 600000;
  // Before the late sweep runs, presence is not judged from a stale clock.
  assert.equal(registry.isAlive('client-a'), true);
  await registry.sweep();
  assert.deepEqual(lost, []);
  assert.equal(registry.inGrace(), true);
  assert.equal(registry.isAlive('client-b'), true);
  assert.equal(registry.list().find(c => c.client_id === 'client-b').alive, true);
  now = 610000; registry.touch({ client_id: 'client-a' });
  for (now = 615000; now < 700000; now += 15000) await registry.sweep();
  now = 700000; await registry.sweep();
  assert.equal(registry.inGrace(), false);
  assert.equal(registry.isAlive('client-a'), true);
  assert.equal(registry.isAlive('client-b'), false);
  assert.deepEqual(lost, ['client-b']);
});

test('eviction at the client cap reports presence loss for a record that was not already lost', async () => {
  let now = 0; const lost = [];
  const registry = createClientRegistry({ now: () => now, intervalMs: 10, missedBeats: 3, startupGraceMs: 0,
    onPresenceLost: c => lost.push(c.client_id) });
  for (let i = 0; i < 512; i++) registry.touch({ client_id: `client-${i}` });
  now = 40; registry.touch({ client_id: 'client-1' });
  await registry.sweep();
  const swept = lost.length; // every stale record except client-1 was already reported once
  registry.touch({ client_id: 'new-client' });
  await new Promise(setImmediate);
  assert.equal(lost.length, swept, 'an already-lost record is not reported twice');
  for (let i = 0; i < 512; i++) registry.touch({ client_id: `fresh-client-${i}` });
  await new Promise(setImmediate);
  assert.ok(lost.includes('client-1'), 'a live record evicted at the cap is reported lost');
  assert.equal(lost.filter(id => id === 'client-1').length, 1);
});
