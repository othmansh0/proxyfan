import os from 'node:os';

const MAX_SCALE = 30;

/**
 * Test time multiplier: 1 on an idle Mac, rising with the 1-minute load per
 * core so wall-clock limits stretch when the machine is busy. A test runner
 * pins it for every file through PROXYFAN_TEST_TIME_SCALE (values below 1 or
 * non-numeric are ignored). Capped at 30 so a real hang is still reported.
 */
export function timeScale(env = process.env, load = os.loadavg()[0], cores = os.availableParallelism()) {
  const forced = env.PROXYFAN_TEST_TIME_SCALE === undefined || env.PROXYFAN_TEST_TIME_SCALE === '' ? NaN : Number(env.PROXYFAN_TEST_TIME_SCALE);
  if (Number.isFinite(forced) && forced >= 1) return Math.min(forced, MAX_SCALE);
  return Math.min(MAX_SCALE, Math.max(1, Math.ceil(load / Math.max(1, cores))));
}

let cachedScale;
/** Scale read once per process, so every limit in one test file agrees. */
export function currentTimeScale() {
  cachedScale ??= timeScale();
  return cachedScale;
}

export const scaled = (ms, scale = currentTimeScale()) => Math.round(ms * scale);
