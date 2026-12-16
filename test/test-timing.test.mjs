import test from 'node:test';
import assert from 'node:assert/strict';
import { scaled, timeScale } from '../scripts/lib/test-timing.mjs';

test('timeScale is 1 when idle and grows with load per core', () => {
  assert.equal(timeScale({}, 2, 14), 1);
  assert.equal(timeScale({}, 14, 14), 1);
  assert.equal(timeScale({}, 15, 14), 2);
  assert.equal(timeScale({}, 200, 14), 15);
});

test('timeScale honours PROXYFAN_TEST_TIME_SCALE and ignores bad values', () => {
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: '3' }, 200, 14), 3);
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: '2.5' }, 0, 14), 2.5);
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: '0.5' }, 0, 14), 1);
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: 'fast' }, 28, 14), 2);
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: '' }, 0, 14), 1);
});

test('timeScale is capped at 30', () => {
  assert.equal(timeScale({}, 10_000, 14), 30);
  assert.equal(timeScale({ PROXYFAN_TEST_TIME_SCALE: '500' }, 0, 14), 30);
  assert.equal(timeScale({}, 50, 0), 30);
});

test('scaled multiplies and rounds milliseconds', () => {
  assert.equal(scaled(5000, 1), 5000);
  assert.equal(scaled(5000, 15), 75_000);
  assert.equal(scaled(333, 1.5), 500);
  assert.ok(scaled(1000) >= 1000);
});
