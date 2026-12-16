import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import lockfile from 'proper-lockfile';
import { uninstallLaunchAgent, LABEL, GUARDIAN_LABEL } from '../src/lib/launchagent.mjs';

async function temporary(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-uninstall-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const plistDir = path.join(root, 'LaunchAgents');
  const stateDir = path.join(root, 'state');
  await fs.mkdir(plistDir, { recursive: true });
  await fs.mkdir(stateDir, { recursive: true });
  return { root, plistDir, stateDir };
}

function fakeLaunchctl(loaded, { stuck = new Set() } = {}) {
  const calls = [];
  const run = async ([command, target, file]) => {
    calls.push(command);
    const label = command === 'bootout' ? path.basename(file, '.plist') : target.split('/').at(-1);
    if (command === 'bootout') {
      if (stuck.has(label)) throw Object.assign(new Error('Boot-out failed: 5: Input/output error'), { code: 5 });
      loaded.delete(label);
    } else if (command === 'print') {
      if (!loaded.has(label)) throw Object.assign(new Error('Could not find service'), { code: 113 });
      return { stdout: `${label} = { state = running }` };
    } else assert.fail(`unexpected launchctl ${command}`);
    return { stdout: '' };
  };
  return { run, calls };
}

test('uninstallLaunchAgent confirms each bootout with launchctl print and keeps a still-loaded plist', async (t) => {
  const { plistDir, stateDir } = await temporary(t);
  const loaded = new Set([LABEL, GUARDIAN_LABEL, 'dev.proxy-mcp.daemon']);
  for (const label of loaded) await fs.writeFile(path.join(plistDir, `${label}.plist`), 'plist');
  const { run, calls } = fakeLaunchctl(loaded, { stuck: new Set([LABEL]) });
  const result = await uninstallLaunchAgent({ plistDir, stateDir, run, uid: 501 });
  assert.equal(result.removed, true);
  assert.deepEqual(result.still_loaded, [LABEL]);
  assert.deepEqual(result.plistPaths.sort(), [GUARDIAN_LABEL, 'dev.proxy-mcp.daemon'].map((label) => path.join(plistDir, `${label}.plist`)).sort());
  // The plist of a job that is still running stays, so a retry can boot it out.
  await fs.access(path.join(plistDir, `${LABEL}.plist`));
  assert.equal(calls.filter((command) => command === 'print').length, 3);
});

test('uninstallLaunchAgent reports unlink errors instead of claiming removal', async (t) => {
  const { plistDir, stateDir } = await temporary(t);
  await fs.mkdir(path.join(plistDir, `${LABEL}.plist`));
  const { run } = fakeLaunchctl(new Set([LABEL]));
  const result = await uninstallLaunchAgent({ plistDir, stateDir, run, uid: 501 });
  assert.equal(result.removed, false);
  assert.equal(result.failed.length, 1);
  assert.equal(result.failed[0].plistPath, path.join(plistDir, `${LABEL}.plist`));
  assert.ok(result.failed[0].error);
});

test('uninstallLaunchAgent refuses while an install holds the lock', async (t) => {
  const { plistDir, stateDir } = await temporary(t);
  await fs.writeFile(path.join(plistDir, `${LABEL}.plist`), 'plist');
  const release = await lockfile.lock(path.join(stateDir, 'install'), { realpath: false });
  try {
    await assert.rejects(uninstallLaunchAgent({ plistDir, stateDir, run: async () => assert.fail('no launchctl'), uid: 501 }),
      { code: 'INSTALL_IN_PROGRESS' });
  } finally { await release(); }
  await fs.access(path.join(plistDir, `${LABEL}.plist`));
});

test('uninstallLaunchAgent with nothing installed creates no state directory', async (t) => {
  const { root, plistDir } = await temporary(t);
  const stateDir = path.join(root, 'absent-state');
  const result = await uninstallLaunchAgent({ plistDir, stateDir, run: async () => assert.fail('no launchctl'), uid: 501 });
  assert.deepEqual(result, { removed: false, reason: 'not installed', plistPaths: [], still_loaded: [], failed: [] });
  await assert.rejects(fs.access(stateDir), { code: 'ENOENT' });
});
