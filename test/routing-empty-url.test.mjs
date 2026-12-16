// W14: macOS refuses `networksetup -setautoproxyurl <service> ''` (exit 4, no
// change), so ProxyFan never sends an empty PAC URL. Every networksetup here is
// an injected fake or the file-backed fixture; node --test provides a
// per-process temporary state home.
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { applyPacRouting, clearPacRouting, setAutoProxyOff, PacServer } from '../src/lib/pac.mjs';
import { clearState, readState, patchState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';
import { rejectEmptyPacUrl, emptyPacUrlError, EMPTY_PAC_URL_OUTPUT } from './fixtures/networksetup-errors.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const execFileP = promisify(execFile);
const FIXTURE = fileURLToPath(new URL('./fixtures/fake-networksetup.mjs', import.meta.url));
const OLD_PAC = 'http://127.0.0.1:8081/proxy.pac';

function fakeNetwork(initial = { enabled: false, url: '' }) {
  const actual = { ...initial }, faults = {}, calls = [];
  return { actual, faults, calls, run: async (_file, [command, service, value]) => {
    calls.push([command, value]);
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url || '(null)'}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    await faults[`${command} ${value}`]?.(service);
    rejectEmptyPacUrl(command, value, service);
    if (command === '-setautoproxyurl') actual.url = value;
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  } };
}
const sets = net => net.calls.filter(([command]) => command.startsWith('-set'));
const apply = (pac, net, extra = {}) => applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac,
  run: net.run, select: async () => 'Wi-Fi', manageLease: false, ...extra });

test('the fixture fake refuses an empty PAC URL like real macOS: exit 4, that message, no change', async t => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-w14-fixture-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const file = path.join(directory, 'network.json');
  const before = JSON.stringify({ service: 'Wi-Fi', url: OLD_PAC, enabled: false });
  await fs.writeFile(file, before);
  const error = await execFileP(process.execPath, [FIXTURE, '-setautoproxyurl', 'Wi-Fi', ''], { env: { ...process.env, PROXYFAN_FAKE_NETWORK_STATE: file } }).catch(e => e);
  assert.equal(error.code, 4);
  assert.equal(error.stdout, EMPTY_PAC_URL_OUTPUT);
  assert.equal(await fs.readFile(file, 'utf8'), before);
});

test('an old disabled ProxyFan PAC URL survives apply and restore byte for byte (file-backed fake)', async t => {
  await clearState();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyfan-w14-bytes-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const file = path.join(directory, 'network.json');
  const before = JSON.stringify({ service: 'Wi-Fi', url: OLD_PAC, enabled: false });
  await fs.writeFile(file, before);
  const commands = [];
  const run = (_file, args) => { commands.push(args); return execFileP(process.execPath, [FIXTURE, ...args], { env: { ...process.env, PROXYFAN_FAKE_NETWORK_STATE: file } }); };
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run, select: async () => 'Wi-Fi', manageLease: false });
  assert.deepEqual(JSON.parse(await fs.readFile(file, 'utf8')), { service: 'Wi-Fi', url: pacUrl, enabled: true });
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: OLD_PAC }, 'recorded exactly as found');
  const result = await clearPacRouting({ pacServer: pac, run, verifyRestore: true });
  assert.equal(result.status, 'restored');
  assert.equal(result.leftover_url, undefined);
  assert.equal(await fs.readFile(file, 'utf8'), before, 'the Mac ends exactly as it was');
  assert.ok(commands.every(([command, , value]) => command !== '-setautoproxyurl' || value), 'no empty URL was sent');
});

test('with no earlier URL, apply and restore never send an empty URL and report the leftover', async t => {
  await clearState();
  const net = fakeNetwork();
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await apply(pac, net);
  net.calls.length = 0;
  const result = await clearPacRouting({ pacServer: pac, run: net.run });
  assert.deepEqual(sets(net), [['-setautoproxystate', 'off']], 'only the flag is switched off');
  assert.equal(result.status, 'restored');
  assert.equal(result.leftover_url, true);
  assert.deepEqual(net.actual, { enabled: false, url: pacUrl });
  assert.equal((await readState()).routing_active, false);
});

test('setAutoProxyOff switches the flag off without an empty URL', async () => {
  const net = fakeNetwork({ enabled: true, url: OLD_PAC });
  await setAutoProxyOff('Wi-Fi', net.run);
  assert.deepEqual(sets(net), [['-setautoproxystate', 'off']]);
  assert.deepEqual(net.actual, { enabled: false, url: OLD_PAC });
});

// The state W13 found on a real Mac, written by builds that sent an empty URL.
const olderBuildState = async (net, pacUrl) => {
  await clearState();
  await patchState({ pid: process.pid, pac_url: pacUrl, pac_port: 18081, proxy_port: 18080, network_service: 'Wi-Fi', domains: [],
    routing_active: true, routing_phase: 'restoring', routing_mode: 'legacy', prior_auto_proxy: { enabled: false, url: '' },
    cleanup_error: 'Command failed: /usr/sbin/networksetup -setautoproxyurl Wi-Fi \n' });
  Object.assign(net.actual, { enabled: true, url: pacUrl });
};

for (const verifyRestore of [false, true]) test(`an older build's stuck restore recovers with only the flag switched off (verify ${verifyRestore})`, async t => {
  const net = fakeNetwork();
  const pacUrl = 'http://127.0.0.1:18081/proxy.pac';
  await olderBuildState(net, pacUrl);
  const result = await clearPacRouting({ run: net.run, verifyRestore });
  assert.deepEqual(sets(net), [['-setautoproxystate', 'off']]);
  assert.equal(result.status, 'restored');
  assert.equal(result.leftover_url, true);
  assert.deepEqual(net.actual, { enabled: false, url: pacUrl });
  const state = await readState();
  assert.equal(state.routing_active, false);
  assert.equal(state.routing_phase, null);
});

test('the next apply after an older build\'s stuck restore succeeds and restores exactly', async t => {
  const net = fakeNetwork();
  const stuckUrl = 'http://127.0.0.1:18081/proxy.pac';
  await olderBuildState(net, stuckUrl);
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await apply(pac, net);
  assert.deepEqual(sets(net)[0], ['-setautoproxystate', 'off'], 'the stuck restore is finished first');
  assert.deepEqual(net.actual, { enabled: true, url: pacUrl });
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: stuckUrl });
  await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.deepEqual(net.actual, { enabled: false, url: stuckUrl });
  assert.ok(net.calls.every(([command, value]) => command !== '-setautoproxyurl' || value));
});

test('an enabled ProxyFan PAC URL left by a crashed run is never recorded as on', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: true, url: OLD_PAC });
  const pac = new PacServer(); t.after(() => pac.stop());
  await assert.rejects(apply(pac, net), { code: 'ROUTING_CONFLICT' });
  await apply(pac, net, { replaceExisting: true });
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: OLD_PAC });
  await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.deepEqual(net.actual, { enabled: false, url: OLD_PAC }, 'our dead PAC is not switched back on');
});

test('a failed restore command raises ROUTING_RESTORE_FAILED with the command, exit code and output, never the exit code', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' });
  const pac = new PacServer(); t.after(() => pac.stop());
  await apply(pac, net);
  net.faults['-setautoproxystate off'] = service => { throw Object.assign(emptyPacUrlError(service), { stderr: 'boom\n' }); };
  const error = await clearPacRouting({ pacServer: pac, run: net.run }).catch(e => e);
  assert.equal(error.code, 'ROUTING_RESTORE_FAILED');
  assert.equal(error.details.exit_code, 4);
  assert.match(error.details.command, /networksetup -setautoproxystate Wi-Fi off$/);
  assert.equal(error.details.stderr, 'boom');
  assert.equal(error.details.stdout, EMPTY_PAC_URL_OUTPUT.trim());
  assert.equal((await readState()).routing_phase, 'restoring', 'recovery state kept');
});

test('a failed apply command raises ROUTING_APPLY_FAILED, keeping its details after the rollback', async t => {
  await clearState();
  const net = fakeNetwork();
  const pac = new PacServer(); t.after(() => pac.stop());
  net.faults['-setautoproxystate on'] = service => { throw emptyPacUrlError(service); };
  const error = await apply(pac, net).catch(e => e);
  assert.equal(error.code, 'ROUTING_APPLY_FAILED');
  assert.equal(error.details.exit_code, 4);
  assert.match(error.details.command, /-setautoproxystate Wi-Fi on$/);
  assert.equal((await readState()).routing_active, false, 'rolled back');
  assert.equal(net.actual.enabled, false);
});
