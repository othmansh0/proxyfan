import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { installHealth } from '../src/lib/install-health.mjs';
import { plistXml } from '../src/lib/launchagent.mjs';
import { clientRegistrationPlan, readClientEntry } from '../src/lib/client-registration.mjs';

// Every dependency is a fake or a temporary directory: no launchctl, no real
// LaunchAgents, no real home, no real daemon and no Codex CLI (env has no PATH).
async function healthy(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-health-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const stateDir = path.join(root, 'state');
  const current = path.join(stateDir, 'runtime/current');
  await fs.mkdir(path.join(current, 'src'), { recursive: true });
  await fs.mkdir(home, { recursive: true });
  await fs.writeFile(path.join(current, 'src/client.mjs'), '');
  await fs.writeFile(path.join(current, 'package.json'), JSON.stringify({ version: '1.2.3' }));
  const plistPath = path.join(root, 'dev.proxyfan.daemon.plist');
  const writePlist = (node) => fs.writeFile(plistPath, plistXml({ programArgs: [node, path.join(current, 'src/server.mjs'), '--daemon', '--pac-port', '9081'] }));
  await writePlist(process.execPath);
  const registration = await clientRegistrationPlan({ client: 'claude', home, stateDir, env: {} });
  const writeEntry = (entry) => fs.writeFile(registration.config_path, JSON.stringify({ mcpServers: { proxyfan: entry } }));
  await writeEntry(registration.entry);
  const deps = {
    stateDir, home, env: {},
    agentStatus: async () => ({ installed: true, plistPath, label: 'dev.proxyfan.daemon', launchctl_state: 'state = running' }),
    probe: async () => true,
    call: async (tool) => tool === 'get_version' ? { version: '1.2.3' } : tool === 'get_proxy_status' ? { port: 8080 } : assert.fail(tool),
  };
  return { root, stateDir, current, deps, registration, writePlist, writeEntry };
}

const check = (result, id, client) => result.checks.find((entry) => entry.id === id && (!client || entry.client === client));

test('a healthy install passes every check', async (t) => {
  const { deps } = await healthy(t);
  const result = await installHealth(deps);
  assert.equal(result.ok, true, JSON.stringify(result.checks.filter((entry) => !entry.ok)));
  for (const id of ['launch_agent_loaded', 'daemon_reachable', 'node_binary_exists', 'runtime_current_exists', 'bridge_entry_exists',
    'versions_match', 'ports', 'client_registered']) assert.ok(check(result, id), id);
  for (const id of ['client_state_dir_matches', 'client_command_exists']) assert.equal(check(result, id, 'claude').ok, true);
  assert.match(check(result, 'ports').detail, /8080/);
  assert.match(check(result, 'ports').detail, /9081/);
});

const failures = [
  ['launch_agent_loaded', async ({ deps }) => ({ ...deps, agentStatus: async () => ({ ...await deps.agentStatus(), launchctl_state: 'not loaded (no such service)' }) })],
  ['daemon_reachable', async ({ deps }) => ({ ...deps, probe: async () => false })],
  ['node_binary_exists', async ({ root, deps, writePlist }) => { await writePlist(path.join(root, 'nvm/v22.1.0/bin/node')); return deps; }],
  ['runtime_current_exists', async ({ current, deps }) => { await fs.rm(current, { recursive: true }); return deps; }],
  ['bridge_entry_exists', async ({ current, deps }) => { await fs.rm(path.join(current, 'src/client.mjs')); return deps; }],
  ['versions_match', async ({ deps }) => ({ ...deps, call: async (tool) => tool === 'get_version' ? { version: '1.0.0' } : deps.call(tool) })],
  ['client_state_dir_matches', async ({ root, deps, registration, writeEntry }) => {
    await writeEntry({ ...registration.entry, env: { PROXYFAN_HOME: path.join(root, 'other-state') } }); return deps;
  }],
  ['client_command_exists', async ({ root, deps, registration, writeEntry }) => {
    await writeEntry({ ...registration.entry, command: path.join(root, 'gone/node') }); return deps;
  }],
  ['client_registered', async ({ deps, registration }) => { await fs.writeFile(registration.config_path, '{}'); return deps; }],
];

for (const [id, breakIt] of failures) {
  test(`${id} failing flips ok to false with a fix`, async (t) => {
    const fixture = await healthy(t);
    const result = await installHealth(await breakIt(fixture));
    const failed = result.checks.find((entry) => entry.id === id);
    assert.equal(result.ok, false);
    assert.equal(failed.ok, false, id);
    assert.ok(failed.fix, `${id} has a fix`);
    assert.ok(failed.detail, `${id} has a detail`);
  });
}

test('readClientEntry reads the proxyfan entry, null when absent', async (t) => {
  const { registration } = await healthy(t);
  assert.deepEqual(await readClientEntry(registration), registration.entry);
  await fs.rm(registration.config_path);
  assert.equal(await readClientEntry(registration), null);
});

test('installHealth refuses real defaults inside a test run', async () => {
  await assert.rejects(installHealth({}), { code: 'REAL_DEFAULTS_BLOCKED' });
});
