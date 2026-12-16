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

// ---- runUninstall: every dependency is a fake or a temporary directory ----
import { runUninstall } from '../src/lib/uninstall.mjs';
import { clientRegistrationPlan } from '../src/lib/client-registration.mjs';

const SCUTIL_PROXY = `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8888
  HTTPProxy : 127.0.0.1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:8081/proxy.pac
}
`;

async function uninstallFixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-run-uninstall-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const stateDir = path.join(root, 'state');
  for (const directory of ['runtime/build-1/src', 'sessions', 'ca']) await fs.mkdir(path.join(stateDir, directory), { recursive: true });
  await fs.writeFile(path.join(stateDir, 'runtime/build-1/src/client.mjs'), 'x'.repeat(1000));
  await fs.writeFile(path.join(stateDir, 'sessions/flows.db'), 'flows');
  await fs.mkdir(home, { recursive: true });
  const calls = [];
  const deps = {
    stateDir, home, env: {},
    daemonStatus: async () => null,
    uninstallAgent: async () => { calls.push('agent'); return { removed: true, plistPaths: ['/fake/dev.proxyfan.daemon.plist'], still_loaded: [], failed: [] }; },
    readRouting: async () => SCUTIL_PROXY,
    scanPorts: async () => [],
    removeCa: async () => { calls.push('ca'); return { removed: true }; },
  };
  return { root, home, stateDir, calls, deps };
}

test('runUninstall refuses while capture is running unless forced', async (t) => {
  const { calls, deps } = await uninstallFixture(t);
  for (const status of [{ routing_active: true }, { capture_scope: { mode: 'app' } }, { capture_lease: { active: true } }, { breakpoints: { pending_count: 1 } }]) {
    await assert.rejects(runUninstall({}, { ...deps, daemonStatus: async () => ({ status }) }), { code: 'CAPTURE_BUSY' });
  }
  await assert.rejects(runUninstall({}, { ...deps, daemonStatus: async () => { throw new Error('rpc timeout'); } }), { code: 'CAPTURE_STATUS_UNKNOWN' });
  assert.deepEqual(calls, []);
  const result = await runUninstall({ force: true }, { ...deps, daemonStatus: async () => ({ status: { routing_active: true } }) });
  assert.equal(result.forced, true);
  assert.deepEqual(calls, ['agent', 'ca']);
});

test('runUninstall removes managed client entries, keeps custom ones and lists what stays', async (t) => {
  const { home, stateDir, deps } = await uninstallFixture(t);
  const claude = await clientRegistrationPlan({ client: 'claude', home, stateDir, env: {} });
  await fs.writeFile(claude.config_path, JSON.stringify({ theme: 'dark', mcpServers: { proxyfan: claude.entry } }));
  const cursor = await clientRegistrationPlan({ client: 'cursor', home, stateDir, env: {} });
  await fs.mkdir(path.dirname(cursor.config_path), { recursive: true });
  const custom = { command: 'node', args: ['/my/checkout/src/client.mjs'] };
  await fs.writeFile(cursor.config_path, JSON.stringify({ mcpServers: { proxyfan: custom } }));
  const result = await runUninstall({}, deps);
  assert.deepEqual(JSON.parse(await fs.readFile(claude.config_path, 'utf8')), { theme: 'dark', mcpServers: {} });
  assert.deepEqual(JSON.parse(await fs.readFile(cursor.config_path, 'utf8')).mcpServers.proxyfan, custom);
  assert.deepEqual(result.clients_removed.map((entry) => [entry.client, entry.removed]), [['claude', ['proxyfan']]]);
  assert.deepEqual(result.routing_left, [{ kind: 'pac', value: 'http://127.0.0.1:8081/proxy.pac' }]);
  assert.equal(result.host_certificate.removed, true);
  assert.equal(result.runtime_purged, false);
  const items = Object.fromEntries(result.left_behind.map((entry) => [entry.item + (entry.client ? `:${entry.client}` : ''), entry]));
  assert.equal(items.state_directory.path, stateDir);
  assert.ok(items.state_directory.size_bytes >= 1005);
  assert.match(items.state_directory.remove, /^rm -rf '/);
  assert.equal(items.runtime.path, path.join(stateDir, 'runtime'));
  assert.equal(items.runtime.size_bytes, 1000);
  assert.ok(items.simulator_ca.remove);
  assert.ok(items.system_proxy.remove);
  assert.equal(items['client_entry:cursor'].config_path, cursor.config_path);
  assert.equal(items.host_ca, undefined);
});

test('runUninstall with --keep-clients and --keep-ca touches neither', async (t) => {
  const { calls, deps } = await uninstallFixture(t);
  const result = await runUninstall({ keepClients: true, keepCa: true }, { ...deps,
    unregister: async () => assert.fail('clients are kept'), plan: async () => assert.fail('clients are kept') });
  assert.deepEqual(calls, ['agent']);
  assert.deepEqual(result.clients_removed, []);
  assert.deepEqual(result.host_certificate, { removed: false, reason: '--keep-ca' });
  const items = result.left_behind.map((entry) => entry.item);
  assert.ok(items.includes('client_registrations'));
  assert.ok(items.includes('host_ca'));
});

test('runUninstall --purge-runtime deletes only the runtime directory, and never while a job is loaded', async (t) => {
  const { stateDir, deps } = await uninstallFixture(t);
  const loaded = await runUninstall({ purgeRuntime: true }, { ...deps,
    uninstallAgent: async () => ({ removed: false, plistPaths: [], still_loaded: ['dev.proxyfan.daemon'], failed: [] }) });
  assert.equal(loaded.runtime_purged, false);
  await fs.access(path.join(stateDir, 'runtime'));
  const agent = loaded.left_behind.find((entry) => entry.item === 'launch_agent');
  assert.equal(agent.label, 'dev.proxyfan.daemon');
  assert.match(agent.remove, /launchctl bootout gui\/\$\(id -u\)\/dev\.proxyfan\.daemon/);
  const result = await runUninstall({ purgeRuntime: true }, deps);
  assert.equal(result.runtime_purged, true);
  await assert.rejects(fs.access(path.join(stateDir, 'runtime')), { code: 'ENOENT' });
  await fs.access(path.join(stateDir, 'sessions/flows.db'));
  assert.equal(result.left_behind.some((entry) => entry.item === 'runtime'), false);
});

test('runUninstall refuses real defaults inside a test run before doing anything', async (t) => {
  const { calls, deps } = await uninstallFixture(t);
  const { home, ...withoutHome } = deps;
  await assert.rejects(runUninstall({}, withoutHome), (error) => error.code === 'REAL_DEFAULTS_BLOCKED' && /home/.test(error.message));
  await assert.rejects(runUninstall({}, {}), { code: 'REAL_DEFAULTS_BLOCKED' });
  assert.deepEqual(calls, []);
});
