import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { HEAVY_LOCK_STALE_MS, isHeavy, listTestFiles, planRun, runPlan } from '../scripts/run-tests.mjs';

const FILES = ['test/a.test.mjs', 'test/daemon-lifecycle.test.mjs', 'test/mcp.integration.test.mjs',
  'test/load-qualify.test.mjs', 'test/reliability.test.mjs', 'test/z.test.mjs'];

test('heavy files are the ones that start real daemons or clients', () => {
  for (const file of FILES.slice(1, 5)) assert.equal(isHeavy(file), true, file);
  for (const file of ['test/a.test.mjs', 'test/remaining-reliability.test.mjs', 'test/daemon-connection-helper.mjs']) assert.equal(isHeavy(file), false, file);
});

test('an idle machine runs light files four at a time and heavy files serially', () => {
  const plan = planRun({ files: FILES, env: {}, load: 2, cores: 14 });
  assert.deepEqual(plan.light, { files: ['test/a.test.mjs', 'test/z.test.mjs'], concurrency: 4 });
  assert.deepEqual(plan.heavy, { files: FILES.slice(1, 5), concurrency: 1 });
  assert.equal(plan.scale, 1);
  assert.equal(plan.testTimeoutMs, 120_000);
  assert.equal(plan.env.PROXYFAN_TEST_TIME_SCALE, '1');
});

test('a loaded machine runs everything serially with stretched limits', () => {
  const plan = planRun({ files: FILES, env: {}, load: 200, cores: 14 });
  assert.equal(plan.light.concurrency, 1);
  assert.equal(plan.scale, 15);
  assert.equal(plan.testTimeoutMs, 15 * 120_000);
  assert.equal(plan.env.PROXYFAN_TEST_TIME_SCALE, '15');
  assert.equal(planRun({ files: FILES, env: {}, load: 40, cores: 14 }).light.concurrency, 2);
  assert.equal(planRun({ files: FILES, env: {}, load: 2, cores: 2 }).light.concurrency, 1);
});

test('PROXYFAN_TEST_CONCURRENCY and PROXYFAN_TEST_TIME_SCALE override the measurement', () => {
  const plan = planRun({ files: FILES, env: { PROXYFAN_TEST_CONCURRENCY: '1', PROXYFAN_TEST_TIME_SCALE: '3' }, load: 0, cores: 14 });
  assert.equal(plan.light.concurrency, 1);
  assert.equal(plan.heavy.concurrency, 1);
  assert.equal(plan.scale, 3);
  assert.equal(planRun({ files: FILES, env: { PROXYFAN_TEST_CONCURRENCY: '6' }, load: 0, cores: 14 }).light.concurrency, 6);
  assert.equal(planRun({ files: FILES, env: { PROXYFAN_TEST_CONCURRENCY: 'many' }, load: 0, cores: 14 }).light.concurrency, 4);
});

test('the runner finds every test file in test/', async () => {
  const expected = (await readdir('test')).filter(name => name.endsWith('.test.mjs')).map(name => `test/${name}`).sort();
  const found = await listTestFiles();
  assert.deepEqual(found.filter(file => /^test\/[^/]+\.test\.mjs$/.test(file)), expected);
  assert.ok(!found.some(file => file.startsWith('test/fixtures/')));
});

function recorder(codes) {
  const calls = [];
  return { calls, runPhase: async (phase, name) => { calls.push(['run', name, phase.files.length]); return codes[name]; },
    lock: async () => { calls.push(['lock']); return async () => { calls.push(['unlock']); }; } };
}

test('heavy files run under the machine-wide lock, and after a light failure', async () => {
  const plan = planRun({ files: FILES, env: {}, load: 2, cores: 14 });
  const failed = recorder({ light: 1, heavy: 0 });
  assert.equal(await runPlan(plan, failed), 1);
  assert.deepEqual(failed.calls, [['run', 'light', 2], ['lock'], ['run', 'heavy', 4], ['unlock']]);

  const heavyFailed = recorder({ light: 0, heavy: 1 });
  assert.equal(await runPlan(plan, heavyFailed), 1);
  assert.deepEqual(heavyFailed.calls.at(-1), ['unlock']);

  const passed = recorder({ light: 0, heavy: 0 });
  assert.equal(await runPlan(plan, passed), 0);
});

test('a phase with no files neither runs nor locks', async () => {
  const lightOnly = recorder({ light: 0 });
  assert.equal(await runPlan(planRun({ files: ['test/a.test.mjs'], env: {}, load: 0, cores: 14 }), lightOnly), 0);
  assert.deepEqual(lightOnly.calls, [['run', 'light', 1]]);
});

test('the heavy lock goes stale after ten minutes', () => {
  assert.equal(HEAVY_LOCK_STALE_MS, 10 * 60_000);
});
