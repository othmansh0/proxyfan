import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import lockfile from 'proper-lockfile';
import { clientRegistrationPlan, registerClient, unregisterClient } from '../src/lib/client-registration.mjs';

async function temporary(t) {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-client-registration-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  return home;
}

async function plan(home, client = 'claude', extra = {}) {
  return clientRegistrationPlan({ client, home, stateDir: path.join(home, 'state'), env: {}, ...extra });
}

const readJson = async (file) => JSON.parse(await fs.readFile(file, 'utf8'));

test('missing config is created with only the proxyfan entry', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home);
  assert.equal((await registerClient(registration)).status, 'registered');
  assert.deepEqual(await readJson(registration.config_path), { mcpServers: { proxyfan: registration.entry } });
});

test('malformed config is refused and left byte-identical', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home);
  await fs.writeFile(registration.config_path, '{ broken');
  await assert.rejects(registerClient(registration), /Cannot parse/);
  assert.equal(await fs.readFile(registration.config_path, 'utf8'), '{ broken');
});

test('entries use the stable state-directory Node when it exists', async (t) => {
  const home = await temporary(t);
  const stableNode = path.join(home, 'state/bin/node');
  assert.notEqual((await plan(home, 'claude', { stableNode })).entry.command, stableNode);
  await fs.mkdir(path.dirname(stableNode), { recursive: true });
  await fs.symlink(process.execPath, stableNode);
  assert.equal((await plan(home, 'claude', { stableNode })).entry.command, stableNode);
  // Default stable path is STATE_DIR/bin/node of the plan's state directory.
  assert.equal((await plan(home)).entry.command, stableNode);
});

test('re-running init replaces entries with the previous absolute Node command instead of adding another', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home, 'claude', { stableNode: path.join(home, 'state/bin/node') });
  await fs.mkdir(path.join(home, 'state/bin'), { recursive: true });
  await fs.symlink(process.execPath, path.join(home, 'state/bin/node'));
  const next = await plan(home);
  const old = { ...registration.entry, command: path.join(home, '.nvm/versions/node/v22.11.0/bin/node') };
  await fs.writeFile(next.config_path, JSON.stringify({ mcpServers: { proxyfan: old, 'proxy-mate': old, other: { command: 'x' } } }));
  assert.equal((await registerClient(next)).status, 'registered');
  const servers = (await readJson(next.config_path)).mcpServers;
  assert.deepEqual(Object.keys(servers).sort(), ['other', 'proxyfan']);
  assert.equal(servers.proxyfan.command, path.join(home, 'state/bin/node'));
});

test('a concurrent registration waits, then fails with a plain message', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home);
  await fs.writeFile(registration.config_path, '{}');
  const release = await lockfile.lock(`${registration.config_path}.proxyfan-registration`, { realpath: false });
  const started = Date.now();
  try { await assert.rejects(registerClient(registration), (error) => error.code === 'ELOCKED' && error.message === 'Another init is running.'); }
  finally { await release(); }
  assert.ok(Date.now() - started >= 200, 'retries before giving up');
  assert.equal((await registerClient(registration)).status, 'registered');
});

test('unregisterClient removes only managed entries, keeps a custom proxyfan entry, backs up and is idempotent', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home, 'cursor');
  await fs.mkdir(path.dirname(registration.config_path), { recursive: true });
  const old = { ...registration.entry, command: '/Users/someone/.volta/tools/image/node/22.1.0/bin/node' };
  const original = JSON.stringify({ theme: 'dark', mcpServers: { proxyfan: registration.entry, 'proxy-mcp': old, other: { command: 'x' } } });
  await fs.writeFile(registration.config_path, original);
  const result = await unregisterClient(registration);
  assert.equal(result.status, 'removed');
  assert.deepEqual(result.removed.sort(), ['proxy-mcp', 'proxyfan']);
  assert.deepEqual(await readJson(registration.config_path), { theme: 'dark', mcpServers: { other: { command: 'x' } } });
  assert.equal(await fs.readFile(result.backup_path, 'utf8'), original);
  assert.equal((await unregisterClient(registration)).status, 'not_registered');

  const custom = { command: '/usr/local/bin/node', args: ['/my/checkout/src/client.mjs'] };
  const otherState = { ...registration.entry, args: [path.join(home, 'other-state/runtime/current/src/client.mjs')] };
  await fs.writeFile(registration.config_path, JSON.stringify({ mcpServers: { proxyfan: custom, 'proxy-mate': otherState } }));
  const kept = await unregisterClient(registration);
  assert.equal(kept.status, 'kept_custom');
  assert.deepEqual(kept.kept, ['proxyfan', 'proxy-mate']);
  assert.deepEqual((await readJson(registration.config_path)).mcpServers, { proxyfan: custom, 'proxy-mate': otherState });
});

test('unregisterClient handles a missing config, a manual client and keeps the symlink', async (t) => {
  const home = await temporary(t);
  const registration = await plan(home);
  assert.equal((await unregisterClient(registration)).status, 'absent');
  await assert.rejects(fs.access(registration.config_path), { code: 'ENOENT' });
  assert.equal((await unregisterClient(await plan(home, 'json'))).status, 'manual');
  const real = path.join(home, 'real.json');
  await fs.writeFile(real, JSON.stringify({ mcpServers: { proxyfan: registration.entry } }));
  await fs.symlink(real, registration.config_path);
  assert.equal((await unregisterClient(registration)).status, 'removed');
  assert.equal((await fs.lstat(registration.config_path)).isSymbolicLink(), true);
  assert.deepEqual((await readJson(real)).mcpServers, {});
});

function codexPlan(home) {
  const state = path.join(home, 'state');
  return { client: 'codex', config_path: path.join(home, 'config.toml'), backup_dir: path.join(home, 'backups'),
    executable: '/fake/codex', arguments: ['mcp', 'add', 'proxyfan'],
    entry: { command: '/node', args: [path.join(state, 'runtime/current/src/client.mjs')], env: { PROXYFAN_HOME: state } } };
}

const exitError = (stderr, stdout = '') => Object.assign(new Error('Command failed'), { code: 1, stdout, stderr });

test('Codex: any non-zero mcp get without JSON output counts as absent', async (t) => {
  const home = await temporary(t);
  const registration = codexPlan(home);
  const calls = [];
  const run = async (_command, args) => {
    calls.push(args.slice(0, 3).join(' '));
    if (args[1] === 'get') throw exitError('Error: server "proxy-mate" does not exist in config\n');
    return { stdout: '' };
  };
  assert.equal((await registerClient(registration, { run })).status, 'registered');
  assert.deepEqual(calls, ['mcp get proxy-mate', 'mcp get proxy-mcp', 'mcp add proxyfan']);
});

test('Codex: a missing CLI or timeout during mcp get still fails', async (t) => {
  const home = await temporary(t);
  const registration = codexPlan(home);
  const run = async () => { throw Object.assign(new Error('spawn /fake/codex ENOENT'), { code: 'ENOENT' }); };
  await assert.rejects(registerClient(registration, { run }), /ENOENT/);
});

test('Codex: a failed add reports the first 300 characters of Codex stderr', async (t) => {
  const home = await temporary(t);
  const registration = codexPlan(home);
  const stderr = `config.toml: invalid key ${'x'.repeat(400)}`;
  const run = async (_command, args) => {
    if (args[1] === 'get') throw exitError('No MCP server named');
    throw exitError(stderr);
  };
  await assert.rejects(registerClient(registration, { run }), (error) => {
    assert.match(error.message, /^Codex registration failed\./);
    assert.ok(error.message.includes(stderr.slice(0, 300)));
    assert.ok(!error.message.includes(stderr.slice(0, 301)));
    return true;
  });
});

test('Codex: unregister removes managed entries only, after a backup', async (t) => {
  const home = await temporary(t);
  const registration = codexPlan(home);
  await fs.writeFile(registration.config_path, 'original');
  const entries = {
    proxyfan: { command: '/old/nvm/bin/node', args: registration.entry.args },
    'proxy-mate': { command: 'bunx', args: ['custom'] },
  };
  const calls = [];
  const run = async (_command, args, options) => {
    assert.equal(options.env.CODEX_HOME, home);
    calls.push(args.join(' '));
    if (args[1] === 'get') {
      if (!entries[args[2]]) throw exitError(`No MCP server named '${args[2]}' found.`);
      return { stdout: JSON.stringify({ name: args[2], transport: { type: 'stdio', ...entries[args[2]] } }) };
    }
    return { stdout: '' };
  };
  const result = await unregisterClient(registration, { run });
  assert.equal(result.status, 'removed');
  assert.deepEqual(result.removed, ['proxyfan']);
  assert.deepEqual(result.kept, ['proxy-mate']);
  assert.equal(await fs.readFile(result.backup_path, 'utf8'), 'original');
  assert.deepEqual(calls.filter((call) => !call.includes(' get ')), ['mcp remove proxyfan']);
  await assert.rejects(unregisterClient(registration, { run: async (_c, args) => {
    if (args[1] === 'remove') throw exitError('permission denied');
    return run(_c, args, { env: { CODEX_HOME: home } });
  } }), /Codex could not remove proxyfan.*permission denied/);
});
