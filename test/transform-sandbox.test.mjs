import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TransformSandbox,
  TransformSandboxError,
  executeTransform,
} from '../src/lib/transform-sandbox.mjs';
import { scaled } from '../scripts/lib/test-timing.mjs';

function hasCode(code) {
  return (error) => error instanceof TransformSandboxError && error.code === code;
}

test('executes a JSON transform with deterministic time/random and isolated globals', async () => {
  const source = `(input) => ({
    value: input.value + 1,
    time: Date.now(),
    random: Math.random(),
    leaked: globalThis.previousExecution ?? null,
    set: (globalThis.previousExecution = "present", true)
  })`;
  const first = await executeTransform({ source, input: { value: 1 } });
  const second = await executeTransform({ source, input: { value: 5 } });
  assert.deepEqual(first, { value: 2, time: 0, random: 0.5, leaked: null, set: true });
  assert.deepEqual(second, { value: 6, time: 0, random: 0.5, leaked: null, set: true });
});

test('interrupts an infinite loop at the CPU deadline', async () => {
  const sandbox = new TransformSandbox({ timeoutMs: 20 });
  const started = Date.now();
  await assert.rejects(sandbox.execute({ source: '() => { while (true) {} }', input: null }),
    (error) => hasCode('TRANSFORM_TIMEOUT')(error) && error.details?.limit === 'cpu');
  assert.ok(Date.now() - started < scaled(2_000));
  sandbox.dispose();
});

// A descheduled process: the wall clock races ahead while no CPU is used.
function stalledClock() {
  let wall = 0;
  return { cpuNowMs: () => 0, wallNowMs: () => (wall += 1_000) };
}
const BUSY_SOURCE = '(input) => { let total = 0; for (let index = 0; index < 300000; index += 1) total += index % 7; return { total }; }';

test('a transform that is descheduled is not timed out', async () => {
  const sandbox = new TransformSandbox({ timeoutMs: 1, wallTimeoutMs: 1_000_000_000, clock: stalledClock() });
  assert.ok((await sandbox.execute({ source: BUSY_SOURCE, input: null })).total > 0);
  sandbox.dispose();
});

test('the wall-clock backstop interrupts a transform that uses no counted CPU', async () => {
  const sandbox = new TransformSandbox({ wallTimeoutMs: 5_000, clock: stalledClock() });
  await assert.rejects(sandbox.execute({ source: '() => { while (true) {} }', input: null }),
    (error) => hasCode('TRANSFORM_TIMEOUT')(error) && error.details?.limit === 'wall');
  sandbox.dispose();
});

test('a guest error raised after the wall deadline keeps its own code', async () => {
  const sandbox = new TransformSandbox({ timeoutMs: 1, wallTimeoutMs: 1_000_000_000, clock: stalledClock() });
  const source = BUSY_SOURCE.replace('return { total };', 'throw new TypeError("late " + total);');
  await assert.rejects(sandbox.execute({ source, input: null }),
    (error) => hasCode('TRANSFORM_EXECUTION_FAILED')(error) && error.details?.guest_error_name === 'TypeError');
  sandbox.dispose();
});

test('wallTimeoutMs is validated like the other limits', () => {
  assert.throws(() => new TransformSandbox({ wallTimeoutMs: 0 }), hasCode('TRANSFORM_INVALID_CONFIGURATION'));
});

test('enforces source, input, output, and memory bounds with stable errors', async () => {
  const sourceBound = new TransformSandbox({ maxSourceBytes: 16 });
  await assert.rejects(sourceBound.execute({ source: `(value) => value /* ${'x'.repeat(40)} */`, input: null }), hasCode('TRANSFORM_SOURCE_TOO_LARGE'));
  sourceBound.dispose();

  const inputBound = new TransformSandbox({ maxInputBytes: 16 });
  await assert.rejects(inputBound.execute({ source: '(value) => value', input: { value: 'x'.repeat(40) } }), hasCode('TRANSFORM_INPUT_TOO_LARGE'));
  inputBound.dispose();

  const outputBound = new TransformSandbox({ maxOutputBytes: 32 });
  await assert.rejects(outputBound.execute({ source: '() => "x".repeat(100)', input: null }), hasCode('TRANSFORM_OUTPUT_TOO_LARGE'));
  outputBound.dispose();

  const memoryBound = new TransformSandbox({ memoryLimitBytes: 2 * 1024 * 1024 });
  await assert.rejects(memoryBound.execute({ source: '() => new Array(1_000_000).fill("memory")', input: null }), hasCode('TRANSFORM_MEMORY_LIMIT'));
  memoryBound.dispose();
});

test('rejects module syntax and host API identifiers before evaluation', async () => {
  for (const source of [
    'async (input) => import("node:fs")',
    '(input) => require("node:fs")',
    '(input) => process.env',
    '(input) => fetch("https://example.test")',
  ]) {
    await assert.rejects(executeTransform({ source, input: null }), hasCode('TRANSFORM_FORBIDDEN_SOURCE'), source);
  }
});

test('rejects non-function, asynchronous, cyclic, and non-JSON results', async () => {
  for (const source of [
    '({ value: true })',
    'async () => ({ value: true })',
    '() => undefined',
    '() => NaN',
    '() => { const value = {}; value.self = value; return value; }',
    '() => new Date(0)',
  ]) {
    await assert.rejects(executeTransform({ source, input: {} }), hasCode('TRANSFORM_INVALID_RESULT'), source);
  }
});

test('accepts JSON only as input and honors explicit disposal', async () => {
  const sandbox = new TransformSandbox();
  await assert.rejects(sandbox.execute({ source: '(value) => value', input: { value: 1n } }), hasCode('TRANSFORM_INVALID_INPUT'));
  sandbox.dispose();
  await assert.rejects(sandbox.execute({ source: '(value) => value', input: null }), hasCode('TRANSFORM_SANDBOX_DISPOSED'));
});
