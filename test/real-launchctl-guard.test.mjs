import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs, existsSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { assertRealServiceCommandAllowed, assertServiceFileAllowed, atomicWriteFile } from '../src/lib/state.mjs';
import { installLaunchAgent } from '../src/lib/launchagent.mjs';
import { activateServiceFiles } from '../src/lib/service-install.mjs';

// On 16 Dec 2026 a work package's first failing test reached the real
// launchctl, stopped the installed service and deleted its plists. This test
// has no red-first run: without the guard it would run the real command.
const realAgents = path.join(os.userInfo().homedir, 'Library', 'LaunchAgents');

test('real launchctl is refused inside test runs unless explicitly allowed', () => {
  assert.ok(process.env.NODE_TEST_CONTEXT, 'node --test marks child processes');
  assert.throws(() => assertRealServiceCommandAllowed(), { code: 'REAL_LAUNCHCTL_BLOCKED' });
  assert.doesNotThrow(() => assertRealServiceCommandAllowed({ NODE_TEST_CONTEXT: 'child-v8', PROXYFAN_ALLOW_REAL_LAUNCHCTL: '1' }));
  assert.doesNotThrow(() => assertRealServiceCommandAllowed({}));
});

test('plists in the real LaunchAgents folder are refused inside test runs, whatever HOME says', async () => {
  const plist = path.join(realAgents, `dev.proxyfan.guard-test-${process.pid}.plist`);
  assert.throws(() => assertServiceFileAllowed(plist), { code: 'REAL_LAUNCHAGENT_FILE_BLOCKED' });
  assert.throws(() => assertServiceFileAllowed(plist, { NODE_TEST_CONTEXT: '1', HOME: '/tmp/elsewhere' }), { code: 'REAL_LAUNCHAGENT_FILE_BLOCKED' });
  assert.doesNotThrow(() => assertServiceFileAllowed(plist, { NODE_TEST_CONTEXT: '1', PROXYFAN_ALLOW_REAL_LAUNCHCTL: '1' }));
  assert.doesNotThrow(() => assertServiceFileAllowed(path.join(os.tmpdir(), 'LaunchAgents', 'x.plist')));
  await assert.rejects(atomicWriteFile(plist, 'never written'), { code: 'REAL_LAUNCHAGENT_FILE_BLOCKED' });
  assert.equal(existsSync(plist), false);
});

test('install with the default runner stops at the guard', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-launchctl-guard-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await assert.rejects(installLaunchAgent({ serverPath: '/fixture/src/server.mjs' }, {
    plistDir: root,
    stage: async () => ({ directory: root, serverPath: path.join(root, 'src/server.mjs'), sourceRoot: root }),
    read: async () => null, ready: async () => assert.fail('never ready'),
    publish: async () => assert.fail('never published'), prune: async () => {},
  }), { code: 'REAL_LAUNCHCTL_BLOCKED' });
});

test('retiring an old plist in the real LaunchAgents folder stops at the guard', async () => {
  // The file does not exist, so even an unguarded run deletes nothing.
  const plistPath = path.join(realAgents, `dev.proxyfan.retired-guard-test-${process.pid}.plist`);
  let published = false;
  await assert.rejects(activateServiceFiles({
    services: [], retired: [{ label: 'dev.proxyfan.retired-guard-test', plistPath }], domain: 'gui/0',
    run: async () => { throw new Error('not loaded'); }, ready: async () => {}, publish: async () => { published = true; },
  }), { code: 'REAL_LAUNCHAGENT_FILE_BLOCKED' });
  assert.equal(published, false);
});
