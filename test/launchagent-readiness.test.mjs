import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { waitForDaemonReady, readInstalledDaemonArgs, plistXml, launchctlOptions, installLaunchAgent, stableNodePath } from '../src/lib/launchagent.mjs';
import { readLastStartupFailure } from '../src/lib/runtime-identity.mjs';
import { nodeLinkPath } from '../src/lib/runtime-install.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';

async function tempDir(t, prefix) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  return dir;
}

test('readiness fails at once with the daemon startup error instead of waiting out the timeout', async () => {
  const started = Date.now();
  let sinceSeen;
  await assert.rejects(waitForDaemonReady({ timeoutMs: 30_000, since: 1234, read: async () => null, probe: async () => false,
    readFailure: async ({ since }) => { sinceSeen = since; return { phase: 'engine', error_code: 'PROXY_PORT_BUSY', error_message: 'Proxy port 8080 is occupied on 127.0.0.1; choose another port.' }; } }),
  (error) => {
    assert.equal(error.code, 'PROXY_PORT_BUSY');
    assert.match(error.message, /could not start \(engine\): Proxy port 8080 is occupied/);
    return true;
  });
  assert.equal(sinceSeen, 1234);
  assert.ok(Date.now() - started < 1000);
  await assert.rejects(waitForDaemonReady({ timeoutMs: 30_000, read: async () => null, probe: async () => false,
    readFailure: async () => ({ phase: 'control' }) }), { code: 'DAEMON_STARTUP_FAILED' });
});

test('readiness still succeeds when the new daemon answers', async () => {
  assert.equal(await waitForDaemonReady({ previousToken: 'old', timeoutMs: 5000, read: async () => ({ token: 'new', controlUrl: 'http://x' }),
    probe: async () => true, readFailure: async () => assert.fail('ready first') }), true);
});

test('readLastStartupFailure returns only a startup failure newer than since and not followed by ready', async (t) => {
  const stateDir = await tempDir(t, 'proxyfan-events-');
  const file = path.join(stateDir, 'daemon.events.jsonl');
  const at = (ms) => new Date(ms).toISOString();
  const since = Date.parse('2026-12-16T10:00:00.000Z');
  assert.equal(await readLastStartupFailure({ since, stateDir }), null);
  const old = { event: 'startup_failed', phase: 'engine', error_code: 'OLD', at: at(since - 1000) };
  await fs.writeFile(file, `${JSON.stringify(old)}\n`);
  assert.equal(await readLastStartupFailure({ since, stateDir }), null);
  const fresh = { event: 'startup_failed', phase: 'engine', error_code: 'PROXY_PORT_BUSY', error_message: 'busy', at: at(since + 10) };
  await fs.appendFile(file, `${JSON.stringify(fresh)}\n{"event":"stopp`);
  assert.deepEqual(await readLastStartupFailure({ since, stateDir }), fresh);
  await fs.appendFile(file, `\n${JSON.stringify({ event: 'ready', at: at(since + 20) })}\n`);
  assert.equal(await readLastStartupFailure({ since, stateDir }), null);
  // Only the tail is read: a large history before the failure does not matter.
  await fs.writeFile(file, `${'x'.repeat(64 * 1024)}\n${JSON.stringify(fresh)}\n`);
  assert.deepEqual(await readLastStartupFailure({ since, stateDir }), fresh);
});

test('installed daemon arguments round-trip through the plist and a missing plist reads as null', async (t) => {
  const dir = await tempDir(t, 'proxyfan-plist-');
  const plistPath = path.join(dir, 'dev.proxyfan.daemon.plist');
  assert.equal(await readInstalledDaemonArgs({ plistPath }), null);
  const programArgs = ['/state/bin/node', '/state/runtime/current/src/server.mjs', '--daemon', '--proxy-port', '18080',
    '--domains-file', '/Users/a & b/<domains>.txt', '--no-routing'];
  await fs.writeFile(plistPath, plistXml({ programArgs, environment: { NOTE: 'x & y' } }));
  assert.deepEqual(await readInstalledDaemonArgs({ plistPath }), ['--proxy-port', '18080', '--domains-file', '/Users/a & b/<domains>.txt', '--no-routing']);
});

test('only bootout gets the longer launchctl timeout', () => {
  assert.equal(launchctlOptions(['bootout', 'gui/501', '/x.plist']).timeout, 45_000);
  assert.equal(launchctlOptions(['bootstrap', 'gui/501', '/x.plist']).timeout, 30_000);
  assert.equal(launchctlOptions(['print', 'gui/501/x']).timeout, 30_000);
});

test('install runs the service through the stable Node link and restores the link after a failed activation', async (t) => {
  assert.ok(path.basename(STATE_DIR).startsWith('proxyfan-test-home-'), 'must never touch a real state directory');
  const dir = await tempDir(t, 'proxyfan-install-');
  const plistDir = path.join(dir, 'LaunchAgents');
  const runtimeDir = path.join(dir, 'runtime/build-1');
  await fs.mkdir(path.join(runtimeDir, 'src'), { recursive: true });
  const stage = async () => ({ directory: runtimeDir, serverPath: path.join(runtimeDir, 'src/server.mjs'), sourceRoot: dir });
  const commands = [];
  const run = async (args) => { commands.push(args[0]); if (args[0] === 'print') throw new Error('not loaded'); };
  const link = nodeLinkPath();
  const nodeTarget = await stableNodePath(process.execPath);
  const otherNode = path.join(dir, 'other-node');
  await fs.writeFile(otherNode, '');
  const result = await installLaunchAgent({ nodeBin: process.execPath, serverPath: '/src/server.mjs' }, {
    plistDir, stage, run, read: async () => null, ready: async () => true,
    publish: async () => path.join(dir, 'runtime/current/src/server.mjs'), prune: async () => {} });
  assert.equal(result.programArgs[0], link);
  assert.equal(await fs.readlink(link), nodeTarget);
  for (const name of ['dev.proxyfan.daemon', 'dev.proxyfan.guardian']) {
    assert.match(await fs.readFile(path.join(plistDir, `${name}.plist`), 'utf8'), new RegExp(`<string>${link}</string>`));
  }
  assert.ok(commands.includes('bootstrap'));
  await assert.rejects(installLaunchAgent({ nodeBin: otherNode, serverPath: '/src/server.mjs' }, {
    plistDir, stage, run, read: async () => null, ready: async () => { throw new Error('not ready'); },
    publish: async () => assert.fail('must not publish'), prune: async () => {} }), /not ready/);
  assert.equal(await fs.readlink(link), nodeTarget);
});
