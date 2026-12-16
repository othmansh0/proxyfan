import test from 'node:test';
import assert from 'node:assert/strict';
import { installPreflight } from '../src/lib/install-preflight.mjs';

const home = '/Users/teammate';
const free = async () => ({ busy: false });
const base = { nodeBin: '/opt/homebrew/bin/node', nodeVersion: '22.11.0', home,
  stable: async (p) => p, loadSqlite: async () => {}, probePort: free, scan: async () => [] };

test('Node older than 22 is refused with the binary it found', async () => {
  const result = await installPreflight({ ...base, nodeVersion: '20.18.0', nodeBin: '/usr/local/bin/node' });
  assert.equal(result.ok, false);
  assert.equal(result.problems[0].code, 'NODE_TOO_OLD');
  assert.match(result.problems[0].message, /Node 22 or newer.*20\.18\.0.*\/usr\/local\/bin\/node/);
  assert.equal(result.node.version, '20.18.0');
});

test('an unloadable SQLite driver is a problem that names the Node version', async () => {
  const result = await installPreflight({ ...base, loadSqlite: async () => { throw new Error('ABI mismatch'); } });
  assert.equal(result.ok, false);
  assert.equal(result.problems[0].code, 'SQLITE_DRIVER_UNLOADABLE');
  assert.match(result.problems[0].message, /22\.11\.0/);
});

test('version-manager Node paths warn with the manager; stable Homebrew paths do not', async () => {
  const cases = [
    [`${home}/.nvm/versions/node/v22.11.0/bin/node`, 'nvm'],
    [`${home}/.local/share/fnm/node-versions/v22.11.0/installation/bin/node`, 'fnm'],
    [`${home}/.fnm/node-versions/v22.11.0/installation/bin/node`, 'fnm'],
    [`${home}/.volta/tools/image/node/22.11.0/bin/node`, 'Volta'],
    [`${home}/.asdf/installs/nodejs/22.11.0/bin/node`, 'asdf'],
    [`${home}/.local/share/mise/installs/node/22.11.0/bin/node`, 'mise'],
    ['/opt/homebrew/Cellar/node@20/20.18.0/bin/node', 'Homebrew'],
  ];
  for (const [nodeBin, manager] of cases) {
    const result = await installPreflight({ ...base, nodeBin });
    assert.equal(result.ok, true, nodeBin);
    assert.equal(result.warnings[0]?.code, 'NODE_PATH_VERSIONED', nodeBin);
    assert.equal(result.node.manager, manager, nodeBin);
    assert.match(result.warnings[0].fix, /init --upgrade/);
  }
  const stable = await installPreflight({ ...base, nodeBin: '/opt/homebrew/Cellar/node/22.11.0/bin/node',
    stable: async () => '/opt/homebrew/bin/node' });
  assert.deepEqual(stable.warnings, []);
  assert.equal(stable.node.manager, null);
  assert.equal(stable.node.path, '/opt/homebrew/bin/node');
});

test('a busy port names its owner and the npx command with another port', async () => {
  const probed = [];
  const result = await installPreflight({ ...base,
    probePort: async (port) => { probed.push(port); return { busy: port === 8080 }; },
    scan: async (ports) => ports.map((port) => ({ port, pid: 4242, comm: '/usr/bin/java' })) });
  assert.deepEqual(probed, [8080, 8081, 8082]);
  assert.equal(result.ok, false);
  assert.equal(result.problems.length, 1);
  const [problem] = result.problems;
  assert.equal(problem.code, 'PORT_BUSY');
  assert.equal(problem.port, 8080);
  assert.match(problem.message, /Port 8080 is used by \/usr\/bin\/java \(pid 4242\)/);
  assert.match(problem.fix, /npx --yes proxyfan@latest init --proxy-port 18080/);
  const control = await installPreflight({ ...base, ports: { proxy: 9000, pac: 9001, control: 9002 },
    probePort: async (port) => ({ busy: port === 9002 }) });
  assert.match(control.problems[0].fix, /--control-port 19002/);
  assert.match(control.problems[0].message, /Port 9002 is in use/);
});

test('ports the existing daemon already owns are not reported busy', async () => {
  const probed = [];
  const existing = { control_port: 8082, status: { port: 8080,
    recent_runtime_events: [{ event: 'ready', proxy_port: 8080, pac_port: 8081, control_port: 8082 }] } };
  const result = await installPreflight({ ...base, existing,
    probePort: async (port) => { probed.push(port); return { busy: true }; } });
  assert.equal(result.ok, true);
  assert.deepEqual(probed, []);
  const partial = await installPreflight({ ...base, existing: { status: { port: 8080 } },
    probePort: async (port) => ({ busy: port === 8081 }) });
  assert.deepEqual(partial.problems.map((p) => p.port), [8081]);
});

test('preflight problems are listed in check order and an empty port set skips probing', async () => {
  const result = await installPreflight({ ...base, nodeVersion: '18.0.0', ports: {},
    loadSqlite: async () => { throw new Error('no'); }, probePort: async () => assert.fail('must not probe') });
  assert.deepEqual(result.problems.map((p) => p.code), ['NODE_TOO_OLD', 'SQLITE_DRIVER_UNLOADABLE']);
});
