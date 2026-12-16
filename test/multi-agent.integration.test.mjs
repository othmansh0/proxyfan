import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { scaled } from '../scripts/lib/test-timing.mjs';

// CPU burners only on the stress leg: these assertions are about phases,
// routing and presence, and burners load every other test on the machine.
const STRESS = process.env.PROXYFAN_TEST_STRESS === '1';

// Run in a fresh process: src modules capture PROXYFAN_HOME at import time.
let qualification;
const qualify = () => qualification ??= runQualification();
async function runQualification() {
  const home = await mkdtemp(path.join(os.tmpdir(), 'multi-test-'));
  const child = spawn(process.execPath, ['scripts/qualify-multi-agent.mjs', '--seconds', '1', '--cpu-factor', STRESS ? '1' : '0'], { env: { ...process.env, PROXYFAN_HOME: home }, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', b => { stdout += b; });
  child.stderr.on('data', b => { stderr += b; });
  const timer = setTimeout(() => child.kill('SIGTERM'), scaled(85000));
  try {
    const code = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', resolve); });
    assert.equal(code, 0, stdout + stderr);
    // The report is the last stdout line; warnings on stderr must not break parsing.
    const report = JSON.parse(stdout.trim().split('\n').at(-1));
    assert.equal(report.passed, true, stderr);
    assert.equal(report.cpu_children, STRESS ? os.cpus().length : 0);
    return report;
  } finally { clearTimeout(timer); await rm(home, { recursive: true, force: true }); }
}

test('three real MCP bridges isolate evidence and survive daemon restarts', { timeout: scaled(90000) }, async () => {
  await qualify();
});

import { fakeHostTrust, networksetupBinary, testTiming } from '../src/lib/test-hooks.mjs';
test('test-only overrides are inert without their explicit gate', () => {
  const env = { PROXYFAN_FAKE_HOST_TRUST: 'trusted', PROXYFAN_FAKE_NETWORKSETUP: '/fake', PROXYFAN_TEST_HEARTBEAT_MS: '1000' };
  assert.equal(fakeHostTrust(env), false);
  assert.equal(networksetupBinary(env), '/usr/sbin/networksetup');
  assert.equal(testTiming('PROXYFAN_TEST_HEARTBEAT_MS', 30000, env), 30000);
  for (const gate of [{ NODE_TEST_CONTEXT: 'child' }, { PROXYFAN_ALLOW_FAKE_NETWORKSETUP: '1' }]) {
    assert.equal(fakeHostTrust({ ...env, ...gate }), true);
    assert.equal(networksetupBinary({ ...env, ...gate }), '/fake');
  }
});

test('union PAC, per-client routing clear, restart re-arm and routing presence cleanup', { timeout: scaled(90000) }, async () => {
  const report = await qualify();
  for (const name of ['union PAC and ownership', 'per-client routing clear', 'hard restart and routing re-arm',
    'external PAC preserved and routing warning', 'presence and guardian']) {
    assert.ok(report.phases.some(p => p.name === name), name);
  }
  assert.deepEqual(report.routing, { claims_survived_restart: 2, vpn_preserved: true, presence_remaining: 1 });
  assert.deepEqual(report.policy_decisions, []);
});

import { failsQualification } from '../scripts/lib/load-support.mjs';
test('a guardian termination decision fails qualification even when ownership prevents signalling', () => {
  assert.equal(failsQualification({ requests: { total: 10, failures: 0 }, guardian: {
    timeline: [{ action: 'unverified_owner_preserved' }], terminations: [],
    policy_decisions: [{ decision: 'would_terminate', reason: 'hung' }],
  } }), true);
});
