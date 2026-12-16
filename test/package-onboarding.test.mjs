import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { clientRegistrationPlan, registerClient, validateClientRegistration } from '../src/lib/client-registration.mjs';
import { initializePackage } from '../src/lib/onboarding.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';

const preflightOk = async () => ({ ok: true, problems: [], warnings: [], node: { path: '/opt/homebrew/bin/node', version: '22.11.0', manager: null } });

async function fixture(t, client = 'claude') {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-package-setup-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const plan = await clientRegistrationPlan({ client, home, stateDir: path.join(home, 'state'), env: {} });
  return { home, plan };
}

test('registration preserves unrelated settings, private backups, symlinks and repeat setup', async (t) => {
  const { home, plan } = await fixture(t);
  const original = JSON.stringify({ theme: 'dark', mcpServers: { another: { command: 'another' } } });
  const target = path.join(home, 'managed-config.json');
  await fs.writeFile(target, original);
  await fs.symlink(target, plan.config_path);
  const result = await registerClient(plan);
  const next = JSON.parse(await fs.readFile(target, 'utf8'));
  assert.equal(next.theme, 'dark');
  assert.deepEqual(next.mcpServers.another, { command: 'another' });
  assert.deepEqual(next.mcpServers['proxyfan'], plan.entry);
  assert.equal((await fs.lstat(plan.config_path)).isSymbolicLink(), true);
  assert.equal(await fs.readFile(result.backup_path, 'utf8'), original);
  assert.equal((await fs.stat(result.backup_path)).mode & 0o777, 0o600);
  assert.equal((await fs.stat(plan.backup_dir)).mode & 0o777, 0o700);
  assert.equal((await registerClient(plan)).status, 'unchanged');
  assert.equal((await fs.readdir(plan.backup_dir)).length, 1);
});

test('invalid client configuration fails before installing a service', async (t) => {
  const { plan } = await fixture(t);
  await fs.writeFile(plan.config_path, '{ invalid');
  let installed = false;
  await assert.rejects(initializePackage({}, { plan: async () => plan, preflight: preflightOk, install: async () => { installed = true; } }), /Cannot parse/);
  assert.equal(installed, false);
  assert.equal(await fs.readFile(plan.config_path, 'utf8'), '{ invalid');
});

test('plain init reuses a healthy busy capture; preview changes no files', async (t) => {
  const { home, plan } = await fixture(t);
  const dependencies = { plan: async () => plan, preflight: preflightOk, inspect: async () => ({ version: 'old', status: { routing_active: true } }),
    install: async () => { assert.fail('must not install'); }, checkEntry: async () => {},
    register: async () => ({ status: 'registered' }) };
  const preview = await initializePackage({ dryRun: true }, dependencies);
  assert.equal(preview.service, 'reuse');
  assert.deepEqual(await fs.readdir(home), []);
  const result = await initializePackage({}, dependencies);
  assert.equal(result.service.status, 'reused');
  assert.ok(result.update_available);
  await assert.rejects(initializePackage({ upgrade: true }, dependencies), /Capture is in use/);
});

test('new install registers only after success and upgrade releases its lease after failure', async (t) => {
  const { plan } = await fixture(t, 'json');
  let registered = false;
  const deps = { plan: async () => plan, inspect: async () => null, preflight: preflightOk, installedArgs: async () => null,
    install: async () => { throw new Error('install failed'); }, register: async () => { registered = true; } };
  await assert.rejects(initializePackage({}, deps), /install failed/);
  assert.equal(registered, false);
  const calls = [];
  deps.inspect = async () => ({ version: 'old', status: {} });
  deps.call = async (tool, args) => {
    calls.push({ tool, args });
    if (tool === 'acquire_capture_lease') return { capture_lease_id: 'owned' };
    if (tool === 'get_proxy_status') return {};
    if (tool === 'list_reverse_proxies') return { reverse_proxies: [] };
    return {};
  };
  await assert.rejects(initializePackage({ upgrade: true }, deps), /install failed/);
  assert.deepEqual(calls.map((item) => item.tool), ['acquire_capture_lease', 'get_proxy_status', 'list_reverse_proxies', 'release_capture_lease']);
  assert.equal(calls.at(-1).args.capture_lease_id, 'owned');
});

test('custom Claude directory and all JSON clients get stable absolute entries', async (t) => {
  const { home } = await fixture(t);
  for (const client of ['claude', 'cursor', 'claude-desktop', 'json']) {
    const plan = await clientRegistrationPlan({ client, home, stateDir: path.join(home, 'state'), env: { CLAUDE_CONFIG_DIR: path.join(home, 'custom') } });
    if (client === 'claude') assert.equal(plan.config_path, path.join(home, 'custom/.claude.json'));
    assert.equal(path.isAbsolute(plan.entry.command), true);
    assert.equal(path.isAbsolute(plan.entry.args[0]), true);
    assert.equal(plan.entry.env.PROXYFAN_HOME, path.join(home, 'state'));
    await validateClientRegistration(plan);
    assert.ok(['registered', 'manual'].includes((await registerClient(plan)).status));
  }
});

test('upgrade preserves reverse listeners and explicit advanced configurations', async (t) => {
  const { plan } = await fixture(t, 'json');
  const calls = [];
  const deps = { plan: async () => plan, inspect: async () => ({ version: 'old', status: {} }), preflight: preflightOk,
    installedArgs: async () => ['--no-trust-ca', '--no-host-trust', '--no-routing'],
    install: async () => assert.fail('must not replace this service'),
    call: async (tool) => {
      calls.push(tool);
      if (tool === 'acquire_capture_lease') return { capture_lease_id: 'owned' };
      if (tool === 'list_reverse_proxies') return { reverse_proxies: [{ id: 'another-task' }] };
      return {};
    } };
  await assert.rejects(initializePackage({ upgrade: true }, deps), /reverse proxies/);
  assert.equal(calls.at(-1), 'release_capture_lease');
  deps.inspect = async () => ({ version: 'old', status: { ca_cert: '/custom/cert.pem' } });
  await assert.rejects(initializePackage({ upgrade: true }, deps), /advanced/);
});

test('a preflight problem stops init before install or registration; dry run reports it', async (t) => {
  const { plan } = await fixture(t, 'json');
  const seen = [];
  const problem = { code: 'PORT_BUSY', port: 8080, message: 'Port 8080 is used by java (pid 7).', fix: 'npx --yes proxyfan@latest init --proxy-port 18080' };
  const deps = { plan: async () => plan, inspect: async () => null,
    preflight: async (options) => { seen.push(options); return { ok: false, problems: [problem, { code: 'SQLITE_DRIVER_UNLOADABLE', message: 'second' }], warnings: [] }; },
    install: async () => assert.fail('must not install'), register: async () => assert.fail('must not register') };
  await assert.rejects(initializePackage({ ports: { proxy: 18080 } }, deps), (error) => {
    assert.equal(error.code, 'PORT_BUSY');
    assert.match(error.message, /Port 8080 is used by java/);
    assert.match(error.message, /--proxy-port 18080/);
    assert.match(error.message, /second/);
    return true;
  });
  assert.deepEqual(seen[0].ports, { proxy: 18080, pac: 8081, control: 8082 });
  assert.equal(seen[0].existing, null);
  const preview = await initializePackage({ dryRun: true }, deps);
  assert.equal(preview.status, 'preview');
  assert.equal(preview.preflight.ok, false);
  assert.equal(preview.preflight.problems[0].code, 'PORT_BUSY');
  assert.equal(preview.state_directory, STATE_DIR);
});

test('reusing a running service checks Node but not its ports', async (t) => {
  const { plan } = await fixture(t, 'json');
  const seen = [];
  const existing = { version: 'old', status: {} };
  const result = await initializePackage({}, { plan: async () => plan, inspect: async () => existing,
    preflight: async (options) => { seen.push(options); return preflightOk(); }, checkEntry: async () => {},
    register: async () => ({ status: 'manual' }) });
  assert.equal(result.service.status, 'reused');
  assert.deepEqual(seen[0].ports, {});
  assert.equal(seen[0].existing, existing);
});

test('reuse of a service not installed by init explains the fix instead of a raw ENOENT', async (t) => {
  const { plan } = await fixture(t, 'json');
  const deps = { plan: async () => plan, preflight: preflightOk,
    inspect: async () => ({ version: '0.9.0', status: { runtime: { entry_root: '/Users/me/checkout/' } } }),
    checkEntry: async (file) => { throw Object.assign(new Error(`ENOENT: no such file or directory, access '${file}'`), { code: 'ENOENT' }); },
    register: async () => assert.fail('must not register a missing bridge') };
  await assert.rejects(initializePackage({ client: 'json' }, deps), (error) => {
    assert.doesNotMatch(error.message, /ENOENT/);
    assert.match(error.message, /\/Users\/me\/checkout/);
    assert.match(error.message, /npx --yes proxyfan@latest init --upgrade --client json/);
    assert.equal(error.code, 'SERVICE_NOT_INSTALLED_BY_INIT');
    return true;
  });
  deps.checkEntry = async () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); };
  await assert.rejects(initializePackage({ client: 'json' }, deps), { code: 'EACCES' });
});

test('upgrade refuses installed options init would drop and keeps an init-installed service', async (t) => {
  const { plan } = await fixture(t, 'json');
  let installs = 0;
  const deps = { plan: async () => plan, preflight: preflightOk, inspect: async () => ({ version: 'old', status: {} }),
    install: async () => { installs++; return { runtime_directory: '/runtime/build-1' }; },
    register: async () => ({ status: 'manual' }),
    call: async (tool) => tool === 'acquire_capture_lease' ? { capture_lease_id: 'owned' }
      : tool === 'list_reverse_proxies' ? { reverse_proxies: [] } : {} };
  for (const args of [['--no-routing', '--domains', '*.example.com'], ['--no-routing', '--domains-file', '/d.txt'],
    ['--no-routing', '--network-service', 'Wi-Fi'], ['--no-routing', '--trust-simulators'], ['--no-routing', '--trust-host-ca'],
    ['--no-routing', '--allow-broad-routing'], ['--no-trust-ca', '--no-host-trust']]) {
    deps.installedArgs = async () => args;
    await assert.rejects(initializePackage({ upgrade: true }, deps), /advanced/, args.join(' '));
  }
  assert.equal(installs, 0);
  deps.installedArgs = async () => ['--no-trust-ca', '--no-host-trust', '--no-routing', '--proxy-port', '18080'];
  const result = await initializePackage({ upgrade: true }, deps);
  assert.equal(result.service.status, 'upgraded');
  assert.equal(result.state_directory, STATE_DIR);
  assert.equal(result.legacy_state_directory, false);
  assert.equal(installs, 1);
});

test('real CLI previews setup without creating daemon state and rejects restricted publishing', async (t) => {
  const { home } = await fixture(t);
  const state = path.join(home, 'not-created');
  const run = promisify(execFile);
  const root = path.resolve(import.meta.dirname, '..');
  const result = await run(process.execPath, ['src/server.mjs', 'init', '--client', 'json', '--dry-run'], {
    cwd: root, env: { ...process.env, PROXYFAN_HOME: state },
  });
  assert.equal(JSON.parse(result.stdout).status, 'preview');
  await assert.rejects(fs.access(state), { code: 'ENOENT' });
  await assert.rejects(run(process.execPath, ['scripts/check-package.mjs'], {
    cwd: root, env: { ...process.env, npm_config_access: 'restricted' },
  }), /public npm/);
});
