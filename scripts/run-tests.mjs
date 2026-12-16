#!/usr/bin/env node
// Usage: node scripts/run-tests.mjs [test files...]
// Runs the suite in two phases so several checkouts can test on one Mac:
// light files with a load-aware concurrency, then files that start real
// daemons or clients one at a time under a machine-wide lock. Every file runs
// in its own process (src modules read PROXYFAN_HOME at import time).
// PROXYFAN_TEST_CONCURRENCY pins the light concurrency; PROXYFAN_TEST_TIME_SCALE
// pins the time scale exported to every file so all limits in a run agree.
import os from 'node:os';
import path from 'node:path';
import { readdir } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import lockfile from 'proper-lockfile';
import { scaled, timeScale } from './lib/test-timing.mjs';

const root = path.resolve(import.meta.dirname, '..');
export const HEAVY_LOCK_PATH = path.join(os.tmpdir(), 'proxyfan-test-heavy.lock');
export const HEAVY_LOCK_STALE_MS = 10 * 60_000;
const BACKSTOP_TEST_TIMEOUT_MS = 120_000;
const HEAVY = [/\.integration\.test\.[cm]?js$/, /(^|\/)daemon-[^/]*\.test\.[cm]?js$/, /(^|\/)load-qualify\.test\.mjs$/, /(^|\/)reliability\.test\.mjs$/];

export const isHeavy = file => HEAVY.some(pattern => pattern.test(file.replaceAll('\\', '/')));

export async function listTestFiles(directory = path.join(root, 'test')) {
  const entries = await readdir(directory, { recursive: true, withFileTypes: true });
  return entries.filter(entry => entry.isFile() && /\.test\.[cm]?js$/.test(entry.name))
    .map(entry => path.relative(root, path.join(entry.parentPath ?? entry.path, entry.name)).replaceAll('\\', '/'))
    .filter(file => !file.startsWith('test/fixtures/')).sort();
}

export function planRun({ files, env = process.env, load = os.loadavg()[0], cores = os.availableParallelism() }) {
  const scale = timeScale(env, load, cores);
  const forced = Number(env.PROXYFAN_TEST_CONCURRENCY);
  const concurrency = Number.isSafeInteger(forced) && forced >= 1 ? forced
    : Math.min(4, Math.max(1, Math.floor(cores / 2 / Math.max(1, load / Math.max(1, cores)))));
  return {
    scale, testTimeoutMs: scaled(BACKSTOP_TEST_TIMEOUT_MS, scale), env: { ...env, PROXYFAN_TEST_TIME_SCALE: String(scale) },
    light: { files: files.filter(file => !isHeavy(file)), concurrency },
    heavy: { files: files.filter(isHeavy), concurrency: 1 },
  };
}

/** Runs both phases; the heavy phase still runs when the light one fails. */
export async function runPlan(plan, { runPhase, lock, interrupted = () => false }) {
  let failed = false;
  if (plan.light.files.length) failed = (await runPhase(plan.light, 'light')) !== 0 || failed;
  if (plan.heavy.files.length && !interrupted()) {
    const release = await lock();
    try { failed = (await runPhase(plan.heavy, 'heavy')) !== 0 || failed; }
    finally { await release(); }
  }
  return failed || interrupted() ? 1 : 0;
}

async function acquireHeavyLock() {
  const options = { realpath: false, lockfilePath: HEAVY_LOCK_PATH, stale: HEAVY_LOCK_STALE_MS,
    onCompromised: error => console.error(`[run-tests] heavy-test lock lost: ${error.message}`) };
  try { return await lockfile.lock(HEAVY_LOCK_PATH, { ...options, retries: 0 }); }
  catch (error) { if (error.code !== 'ELOCKED') throw error; }
  console.error(`[run-tests] Another checkout is running daemon tests; waiting for ${HEAVY_LOCK_PATH}`);
  return lockfile.lock(HEAVY_LOCK_PATH, { ...options, retries: { forever: true, retries: 10, minTimeout: 1000, maxTimeout: 5000 } });
}

async function main(argv) {
  const files = argv.length ? argv : await listTestFiles();
  const plan = planRun({ files });
  let child = null, interrupted = false;
  const forward = signal => { interrupted = true; child?.kill(signal); };
  process.on('SIGINT', forward); process.on('SIGTERM', forward);
  console.error(`[run-tests] time scale ${plan.scale}; ${plan.light.files.length} light files at concurrency ${plan.light.concurrency}; ${plan.heavy.files.length} daemon files serially`);
  const runPhase = (phase, name) => new Promise((resolve, reject) => {
    console.error(`[run-tests] ${name} phase: ${phase.files.length} files`);
    child = spawn(process.execPath, ['--test', '--test-reporter=spec', `--test-concurrency=${phase.concurrency}`,
      `--test-timeout=${plan.testTimeoutMs}`, ...phase.files], { cwd: root, env: plan.env, stdio: 'inherit' });
    child.on('error', reject);
    child.on('close', (code, signal) => { child = null; resolve(signal ? 1 : code); });
  });
  process.exitCode = await runPlan(plan, { runPhase, lock: acquireHeavyLock, interrupted: () => interrupted });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main(process.argv.slice(2));
