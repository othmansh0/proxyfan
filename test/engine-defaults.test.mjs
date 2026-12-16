// A stopped daemon engine restarted by start_app_capture keeps the daemon's own
// engine options (body-capture mode, SOCKS, TLS passthrough). Real tools and
// engine; networksetup, Simulator ops and timers are injected fakes. Runs in
// the per-process temporary state directory node --test provides.
import { rejectEmptyPacUrl } from './fixtures/networksetup-errors.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { makeTools, INTERNAL_ROUTING_CONTROL } from '../src/lib/tools.mjs';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { clearState, patchState } from '../src/lib/state.mjs';
import { STATE_DIR } from '../src/lib/config.mjs';

assert.match(STATE_DIR, /proxyfan-test-home-/);
const UDID = 'ABCDEF01-2345-6789-ABCD-EF0123456789';
const owner = { client_id: 'client-owner', task_id: 'task-a' };
const DEFAULTS = Object.freeze({ captureBodyMode: 'metadata_only', enableSocks: true, tlsPassthrough: ['pinned.example.com'] });

function fakeNetworksetup() {
  const actual = { enabled: false, url: '' };
  return async (_file, [command, _service, value]) => {
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    if (command === '-setautoproxyurl') { rejectEmptyPacUrl(command, value); actual.url = value; }
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  };
}

const appOps = {
  resolveApplication: async ({ bundle_id }) => ({ device: { udid: UDID, name: 'Fake iPhone' }, developerDir: '/fake', appPath: '/fake/Selected.app', bundle_id }),
  trustDevices: async () => ({ ok: true, trusted: [{ udid: UDID, name: 'Fake iPhone' }], failed: [], results: [] }),
  verifyCertificate: async () => ({ ok: true, system_tls_verified: true }),
  restartApp: async () => ({ restarted: [], failed: [] }),
  createClassifier: () => Object.assign(async () => 'selected', { status: () => ({ coverage: 'observed' }) }),
};

const freePort = () => new Promise((resolve, reject) => {
  const server = net.createServer();
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
});

async function fixture(t, options = {}) {
  await clearState();
  await fs.rm(path.join(STATE_DIR, 'routing-claims.json'), { force: true });
  await fs.rm(path.join(STATE_DIR, 'leases.json'), { force: true });
  const engine = new ProxyEngine();
  const starts = [];
  const realStart = engine.start.bind(engine);
  // Record what the tools ask for; never open a real SOCKS listener in tests.
  engine.start = async (opts = {}) => { starts.push(opts); return realStart({ ...opts, enableSocks: false }); };
  const pac = new PacServer();
  const tools = makeTools({ engine, pacServer: pac, run: fakeNetworksetup(), select: async () => 'Fake', pacPort: 0,
    setTimer: () => 0, clearTimer: () => {}, clientRegistry: { isAlive: () => true, list: () => [] },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }), appCaptureOps: appOps, ...options });
  t.after(async () => {
    await tools.stop_proxy({ force: true }, owner).catch(() => {});
    await tools[INTERNAL_ROUTING_CONTROL].stop();
    await pac.stop();
  });
  return { tools, engine, starts };
}

test('a stopped daemon engine restarted by start_app_capture keeps the daemon\'s engine options', async t => {
  const f = await fixture(t, { mode: 'daemon', engineDefaults: DEFAULTS });
  const port = await freePort();
  await patchState({ daemon_proxy_port: port });
  await f.tools.start_app_capture({ udid: UDID, bundle_id: 'com.example.app', port: 0, pac_port: 0 }, owner);
  assert.equal(f.starts.length, 1);
  assert.equal(f.starts[0].port, port, 'the configured daemon port is restored');
  assert.equal(f.starts[0].captureBodyMode, 'metadata_only', 'a metadata-only daemon must not start storing bodies');
  assert.equal(f.starts[0].enableSocks, true);
  assert.deepEqual(f.starts[0].tlsPassthrough, ['pinned.example.com']);
});

test('explicit start_proxy arguments override the daemon\'s engine options', async t => {
  const f = await fixture(t, { mode: 'daemon', engineDefaults: DEFAULTS });
  await f.tools.start_proxy({ port: 0, capture_body_mode: 'text', enable_socks: false, tls_passthrough: ['other.example.com'] }, owner);
  assert.equal(f.starts[0].captureBodyMode, 'text');
  assert.equal(f.starts[0].enableSocks, false);
  assert.deepEqual(f.starts[0].tlsPassthrough, ['other.example.com']);
  await f.tools.stop_proxy({ force: true }, owner);
  await f.tools.start_proxy({ port: 0 }, owner);
  assert.equal(f.starts[1].captureBodyMode, 'metadata_only', 'omitted arguments fall back to the daemon defaults');
  assert.equal(f.starts[1].enableSocks, true);
});

test('in-process mode without engine defaults keeps the built-in defaults', async t => {
  const f = await fixture(t);
  await f.tools.start_proxy({ port: 0 }, owner);
  assert.equal(f.starts[0].captureBodyMode, 'text');
  assert.equal(f.starts[0].enableSocks, false);
  assert.equal(f.starts[0].allowRemote, false);
  assert.deepEqual(f.starts[0].allowedRemoteIps, []);
  assert.equal(f.starts[0].remoteAccessTtlSeconds, 3600);
});
