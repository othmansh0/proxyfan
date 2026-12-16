import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';

const run = promisify(execFile);
const root = path.resolve(import.meta.dirname, '..');

async function tempHome(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-cli-wiring-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  return path.join(dir, 'state-not-created');
}

const cli = (args, home) => run(process.execPath, ['src/server.mjs', ...args], { cwd: root, env: { ...process.env, PROXYFAN_HOME: home } });

test('uninstall-only flags are refused with other commands', async (t) => {
  const home = await tempHome(t);
  for (const flag of ['--force', '--keep-clients', '--purge-runtime']) {
    await assert.rejects(cli(['status', flag], home), (error) => /require uninstall/.test(error.stderr));
  }
  await assert.rejects(cli(['init', '--keep-clients'], home), (error) => /require uninstall|init only accepts/.test(error.stderr));
});

test('init accepts port flags, rejects other daemon options, and checks the named ports', async (t) => {
  const home = await tempHome(t);
  await assert.rejects(cli(['init', '--dry-run', '--client', 'json', '--domains', '*.example.com'], home),
    (error) => /--proxy-port, --pac-port and --control-port/.test(error.stderr));
  await assert.rejects(cli(['init', '--dry-run', '--client', 'json', '--proxy-port', '70000'], home),
    (error) => /--proxy-port must be an integer/.test(error.stderr));

  const busy = net.createServer();
  await new Promise((resolve) => busy.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => busy.close(resolve)));
  const port = busy.address().port;
  const { stdout } = await cli(['init', '--dry-run', '--client', 'json', '--proxy-port', String(port)], home);
  const preview = JSON.parse(stdout);
  assert.equal(preview.status, 'preview');
  const problem = preview.preflight.problems.find((entry) => entry.code === 'PORT_BUSY');
  assert.ok(problem, 'the busy port named on the command line is reported');
  assert.match(problem.message, new RegExp(String(port)));
  await assert.rejects(fs.access(home), { code: 'ENOENT' });
});
