import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
process.env.PROXYFAN_HOME = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-routing-hardening-'));
const { applyPacRouting, clearPacRouting, PacServer, createRoutingController, LEASE_CHECK_MS, recordRoutingSuspension, rearmRouting } = await import('../src/lib/pac.mjs');
const { createPacHost, ExternalPacServer, createDaemonPacServer, probePort } = await import('../src/lib/pac-host.mjs');
const { createRoutingClaimsStore } = await import('../src/lib/routing-claims.mjs');
const { createGuardian } = await import('../src/lib/guardian.mjs');
const { startGuardian } = await import('../src/guardian.mjs');
const { clearState, readState, patchState } = await import('../src/lib/state.mjs');

// A fake networksetup: never the real command. Whether macOS clears the URL on
// `-setautoproxyurl <svc> ''` is unknown, so tests run under both answers.
function fakeNetwork(initial = { enabled: false, url: '' }, { emptyClears = true } = {}) {
  const actual = { ...initial }, faults = {}, calls = [];
  return { actual, faults, calls, run: async (_file, [command, _service, value], options) => {
    calls.push({ command, value, options });
    if (command === '-getautoproxyurl') return { stdout: `URL: ${actual.url || '(null)'}\nEnabled: ${actual.enabled ? 'Yes' : 'No'}\n` };
    if (command === '-getwebproxy' || command === '-getsecurewebproxy') return { stdout: 'Enabled: No\n' };
    await faults[`${command} ${value}`]?.();
    if (command === '-setautoproxyurl' && (value || emptyClears)) actual.url = value;
    if (command === '-setautoproxystate') actual.enabled = value === 'on';
    return { stdout: '' };
  } };
}
const freePort = async () => {
  const srv = http.createServer(); await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address(); await new Promise(r => srv.close(r)); return port;
};
const fakeTimers = (start = 0) => {
  let clock = start, id = 0; const timers = new Map();
  return { timers, now: () => clock, advance: ms => { clock += ms; },
    setTimer: (fn, ms) => { const key = ++id; timers.set(key, { fn, ms }); return key; },
    clearTimer: key => { timers.delete(key); },
    fire: () => { const [[key, { fn }]] = [...timers]; timers.delete(key); return fn(); },
    delays: () => [...timers.values()].map(t => t.ms) };
};

// Item 1: guardian PAC host selection.
test('port probe tells an empty port from a listener', async t => {
  assert.equal(await probePort(await freePort()), 'refused');
  const srv = http.createServer(); await new Promise(r => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => srv.close(r)));
  assert.equal(await probePort(srv.address().port), 'open');
});

test('a slow guardian gets a bounded retry and a retryable error, never the in-process fallback', async t => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-host-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const host = createPacHost({ port: 0, directory, readState: async () => null });
  await host.start(); t.after(() => host.stop());
  let slow = true, fetches = 0; const waits = [], logs = [];
  const { fetchExistingPac } = await import('../src/lib/pac.mjs');
  const adapter = createDaemonPacServer({ env: { PROXYFAN_PAC_HOST: 'guardian' }, log: (...args) => logs.push(args),
    wait: async ms => { waits.push(ms); },
    externalOptions: { fetchPac: async (...args) => { fetches++; return slow ? null : fetchExistingPac(...args); } } });
  t.after(() => adapter.stop());
  const error = await adapter.start(host.port).then(() => null, e => e);
  assert.equal(error?.code, 'PAC_HOST_UNAVAILABLE');
  assert.equal(error.retryable, true);
  assert.match(error.message, /did not answer in time/);
  assert.equal(fetches, 3); assert.deepEqual(waits, [250, 500]);
  assert.equal(adapter.server, null, 'no in-process PAC server was started');
  assert.ok(!logs.some(args => args.join(' ').includes('fallback')));
  // Not latched: the next start uses the guardian once it answers.
  slow = false;
  assert.equal(await adapter.start(host.port), host.port);
  assert.equal(adapter.port, host.port);
  assert.equal(adapter.server, null);
});

test('the in-process fallback is used only for an empty port and is re-evaluated after it stops', async t => {
  const port = await freePort(); const logs = [];
  const adapter = createDaemonPacServer({ env: { PROXYFAN_PAC_HOST: 'guardian' }, log: (...args) => logs.push(args) });
  t.after(() => adapter.stop());
  adapter.setBody('fallback body');
  assert.equal(await adapter.start(port), port);
  assert.ok(adapter.server, 'fallback serves the empty port');
  assert.equal(await (await fetch(`http://127.0.0.1:${port}/proxy.pac`)).text(), 'fallback body');
  assert.equal(await adapter.start(port), port, 'a running fallback keeps the port');
  await adapter.stop();
  // The guardian comes back on the port; the next routing use adopts it.
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-host-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const host = createPacHost({ port, directory, readState: async () => null });
  await host.start(); t.after(() => host.stop());
  assert.equal(await adapter.start(port), port);
  assert.equal(adapter.server, null, 'guardian host used, not a second fallback');
  assert.ok(logs.some(args => args.join(' ').includes('fallback')));
});

test('a foreign listener on the PAC port is reported, not replaced', async t => {
  const foreign = http.createServer((req, res) => res.end('foreign'));
  await new Promise(r => foreign.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => { foreign.closeAllConnections(); foreign.close(r); }));
  const adapter = createDaemonPacServer({ env: { PROXYFAN_PAC_HOST: 'guardian' }, log: () => {} });
  await assert.rejects(adapter.start(foreign.address().port), { code: 'PAC_PORT_BUSY' });
  assert.equal(adapter.server, null);
  await assert.rejects(new ExternalPacServer({ probe: async () => 'refused', fetchPac: async () => null }).start(1),
    { code: 'PAC_HOST_UNAVAILABLE', reason: 'absent' });
});

test('guardian retries its PAC host on the tick after a failed bind', async t => {
  let starts = 0, port = null, tickFn;
  const logs = [], handlers = {};
  const controller = startGuardian({ tick: async () => {}, env: { PROXYFAN_PAC_HOST: 'guardian', PROXYFAN_PAC_PORT: '8081' },
    pacHostFactory: () => ({ get port() { return port; },
      start: async () => { starts++; if (starts < 3) throw Object.assign(new Error('busy'), { code: 'EADDRINUSE' }); port = 8081; },
      stop: async () => { port = null; } }),
    interval: fn => { tickFn = fn; return 1; }, clear: () => {}, timeout: () => 2, clearTimeout: () => {},
    once: (sig, fn) => { handlers[sig] = fn; }, exit: () => {}, log: (...args) => logs.push(args) });
  await controller.ready;
  assert.equal(starts, 1);
  const settle = () => new Promise(r => setImmediate(r));
  await tickFn(); await settle(); assert.equal(starts, 2);
  await tickFn(); await settle(); assert.equal(starts, 3);
  assert.equal(port, 8081);
  await tickFn(); await settle(); assert.equal(starts, 3, 'no retries once bound');
  assert.equal(logs.filter(args => args[1] === 'PAC host unavailable').length, 1, 'one log per outage');
  assert.ok(logs.some(args => args[1] === 'PAC host started'));
  await handlers.SIGTERM();
  assert.equal(port, null);
});

// Item 2: an interrupted restore is finished, not reported as external.
for (const emptyClears of [true, false]) for (const priorUrl of ['http://corp.example/proxy.pac', '']) test(`a half-finished restore is completed (prior url ${JSON.stringify(priorUrl)}, empty clears ${emptyClears})`, async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: priorUrl }, { emptyClears });
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  assert.equal(net.actual.enabled, true);
  const left = priorUrl || emptyClears ? priorUrl : pacUrl;
  net.faults['-setautoproxystate off'] = async () => { throw new Error('networksetup failed'); };
  await assert.rejects(clearPacRouting({ pacServer: pac, run: net.run }), /networksetup failed/);
  assert.deepEqual(net.actual, { enabled: true, url: left }, 'restore stopped after the URL step');
  delete net.faults['-setautoproxystate off'];
  const result = await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.equal(result.status, 'restored');
  assert.equal(result.leftover_url, left === pacUrl ? true : undefined);
  assert.deepEqual(net.actual, { enabled: false, url: left });
  assert.equal((await readState()).routing_active, false);
});

// W3 item 1 (D3): the next apply finishes a half-finished restore first.
const failSecondRestoreCommand = async (net, pac) => {
  net.faults['-setautoproxystate off'] = async () => { throw new Error('networksetup failed'); };
  await assert.rejects(clearPacRouting({ pacServer: pac, run: net.run }), /networksetup failed/);
  delete net.faults['-setautoproxystate off'];
  assert.equal((await readState()).routing_phase, 'restoring');
};
for (const emptyClears of [true, false]) test(`the next apply after a half-finished restore records the original prior (empty clears ${emptyClears})`, async t => {
  await clearState();
  const original = { enabled: false, url: 'http://corp.example/proxy.pac' };
  const net = fakeNetwork(original, { emptyClears });
  const pac = new PacServer(); t.after(() => pac.stop());
  const apply = () => applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  await apply();
  await failSecondRestoreCommand(net, pac);
  assert.deepEqual(net.actual, { enabled: true, url: original.url }, 'our leftover flag is on');
  const { pacUrl } = await apply();
  assert.deepEqual(net.actual, { enabled: true, url: pacUrl });
  assert.deepEqual((await readState()).prior_auto_proxy, original);
  assert.equal((await readState()).routing_phase, 'active');
  assert.equal((await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true })).status, 'restored');
  assert.deepEqual(net.actual, original);
});

test('set_proxy_routing claims after a half-finished restore record the original prior', async t => {
  await clearState();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-claims-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const original = { enabled: false, url: 'http://corp.example/proxy.pac' };
  const net = fakeNetwork(original), pac = new PacServer(); t.after(() => pac.stop());
  await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  await failSecondRestoreCommand(net, pac);
  const controller = createRoutingController({ claims: createRoutingClaimsStore({ directory }), pacServer: pac, proxyPort: 8080, pacPort: 0,
    run: net.run, select: async () => 'Wi-Fi', record: async () => {} });
  t.after(() => controller.stop());
  const status = await controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 3600 });
  assert.equal(status.active, true);
  assert.equal(net.actual.enabled, true);
  assert.equal(net.actual.url, (await readState()).pac_url);
  assert.deepEqual((await readState()).prior_auto_proxy, original);
});

test('controller sync with a live claim re-applies the PAC URL after a half-finished restore', async t => {
  await clearState();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-claims-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const net = fakeNetwork(), pac = new PacServer(); t.after(() => pac.stop());
  const controller = createRoutingController({ claims: createRoutingClaimsStore({ directory }), pacServer: pac, proxyPort: 8080, pacPort: 0,
    run: net.run, select: async () => 'Wi-Fi', record: async () => {} });
  t.after(() => controller.stop());
  await controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 3600 });
  const { pac_url: pacUrl } = await readState();
  await failSecondRestoreCommand(net, pac);
  assert.notEqual(pac.port, null, 'the PAC server is still up after a failed restore');
  net.calls.length = 0;
  await controller.sync();
  const urls = net.calls.filter(c => c.command === '-setautoproxyurl').map(c => c.value);
  assert.ok(urls.length && urls.at(-1) === (await readState()).pac_url, `re-issued our PAC URL (got ${JSON.stringify(urls)})`);
  assert.equal(net.actual.enabled, true);
  assert.equal(net.actual.url, (await readState()).pac_url);
  assert.equal((await readState()).routing_phase, 'active');
  assert.ok(pacUrl);
});

// W3 item 2 (A4a): a lease armed at apply time restores with its own budget.
for (const spent of ['deadline', 'signal']) test(`a lease restore is not bound to the apply's ${spent}`, async t => {
  await clearState();
  const timers = fakeTimers(Date.now());
  const net = fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' });
  const pac = new PacServer(timers); t.after(() => pac.stop());
  const abort = new AbortController();
  await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi',
    durationSeconds: 60, ...(spent === 'deadline' ? { deadline: performance.now() + 2000 } : { signal: abort.signal }) });
  assert.equal(net.actual.enabled, true);
  if (spent === 'deadline') await new Promise(r => setTimeout(r, 2050)); else abort.abort();
  const errors = []; const write = process.stderr.write;
  process.stderr.write = (chunk, ...rest) => { errors.push(String(chunk)); return true; };
  net.calls.length = 0;
  try {
    timers.advance(61_000); timers.fire();
    for (let i = 0; i < 50 && (await readState()).routing_active; i++) await new Promise(r => setTimeout(r, 10));
  } finally { process.stderr.write = write; }
  assert.deepEqual(errors, []);
  assert.deepEqual(net.actual, { enabled: false, url: 'http://corp.example/proxy.pac' });
  assert.equal((await readState()).routing_active, false);
  const restore = net.calls.filter(c => c.command.startsWith('-set'));
  assert.equal(restore.length, 2);
  assert.ok(restore.every(c => c.options.timeout > 0 && !c.options.signal?.aborted));
});

// W3 item 4 (A4c): a restore that finished but died before its state write.
for (const emptyClears of [true, false]) for (const priorUrl of ['http://corp.example/proxy.pac', '']) test(`a completed restore without its state write is restored, with no commands (prior url ${JSON.stringify(priorUrl)}, empty clears ${emptyClears})`, async t => {
  await clearState();
  const prior = { enabled: false, url: priorUrl };
  const net = fakeNetwork(prior, { emptyClears });
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  // Both restore commands ran; the process died before routing_active: false.
  await patchState({ routing_phase: 'restoring' });
  await net.run(null, ['-setautoproxyurl', 'Wi-Fi', priorUrl]); await net.run(null, ['-setautoproxystate', 'Wi-Fi', 'off']);
  net.calls.length = 0;
  const result = await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.equal(result.status, 'restored');
  assert.equal(result.leftover_url, !priorUrl && !emptyClears ? true : undefined);
  assert.deepEqual(net.calls.filter(c => c.command.startsWith('-set')), []);
  assert.deepEqual(net.actual, { enabled: false, url: priorUrl || emptyClears ? priorUrl : pacUrl });
  assert.equal((await readState()).routing_active, false);
});

test('a genuine external change during a restore stays changed_externally', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' });
  const pac = new PacServer(); t.after(() => pac.stop());
  await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  await patchState({ routing_phase: 'restoring' });
  Object.assign(net.actual, { enabled: false, url: 'http://vpn.example/proxy.pac' });
  net.calls.length = 0;
  assert.equal((await clearPacRouting({ pacServer: pac, run: net.run })).status, 'changed_externally');
  assert.deepEqual(net.calls.filter(c => c.command.startsWith('-set')), []);
  assert.deepEqual(net.actual, { enabled: false, url: 'http://vpn.example/proxy.pac' });
});

// W3 item 5 (A5): an empty prior URL, whatever macOS does with it.
for (const emptyClears of [true, false]) test(`our own disabled leftover PAC URL is not recorded as the prior setting (empty clears ${emptyClears})`, async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: 'http://127.0.0.1:8081/proxy.pac' }, { emptyClears });
  const pac = new PacServer(); t.after(() => pac.stop());
  const { pacUrl } = await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: '' });
  net.calls.length = 0;
  const result = await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.equal(result.status, 'restored');
  assert.deepEqual(net.calls.filter(c => c.command.startsWith('-set')).map(c => [c.command, c.value]),
    [['-setautoproxyurl', ''], ['-setautoproxystate', 'off']], 'empty URL first, flag off last');
  assert.equal(net.calls.at(-1).command, '-getautoproxyurl', 'read back after an empty-URL restore');
  assert.equal(net.actual.enabled, false);
  assert.equal(net.actual.url, emptyClears ? '' : pacUrl);
  assert.equal(result.leftover_url, emptyClears ? undefined : true);
  assert.equal((await readState()).routing_active, false);
  // A foreign disabled PAC is still a prior setting to restore.
  await clearState();
  const corp = fakeNetwork({ enabled: false, url: 'http://127.0.0.1:9000/other.pac' }, { emptyClears });
  await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: corp.run, select: async () => 'Wi-Fi', manageLease: false });
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: 'http://127.0.0.1:9000/other.pac' });
  await clearPacRouting({ pacServer: pac, run: corp.run });
});

test('an empty-URL restore that leaves a foreign URL or an enabled flag still fails verification', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: '' }, { emptyClears: false });
  const pac = new PacServer(); t.after(() => pac.stop());
  await applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  // Something re-enables the flag after our `off`: never call that restored.
  const run = async (file, args, options) => { const r = await net.run(file, args, options); if (args[0] === '-setautoproxystate') net.actual.enabled = true; return r; };
  await assert.rejects(clearPacRouting({ pacServer: pac, run, verifyRestore: true }), { code: 'ROUTING_RESTORE_FAILED' });
  assert.equal((await readState()).routing_active, true, 'recovery state kept');
});

test('claims are re-armed after a restore that left our disabled PAC URL behind', async t => {
  await clearState();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-claims-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const net = fakeNetwork({ enabled: false, url: '' }, { emptyClears: false }), pac = new PacServer(); t.after(() => pac.stop());
  const claims = createRoutingClaimsStore({ directory }), events = [];
  const record = async (event, fields) => { events.push(event); };
  const controller = createRoutingController({ claims, pacServer: pac, proxyPort: 8080, pacPort: 0, run: net.run, select: async () => 'Wi-Fi', record });
  t.after(() => controller.stop());
  await controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 3600 });
  const state = await readState();
  await recordRoutingSuspension({ claims, state, reason: 'daemon_restart', record });
  await clearPacRouting({ pacServer: pac, run: net.run, verifyRestore: true });
  assert.deepEqual(net.actual, { enabled: false, url: state.pac_url }, 'leftover URL, flag off');
  await rearmRouting({ claims, controller, run: net.run, record, retryDelays: [] });
  assert.ok(events.includes('routing_rearmed'), JSON.stringify(events));
  assert.equal(net.actual.enabled, true);
  assert.deepEqual((await readState()).prior_auto_proxy, { enabled: false, url: '' });
});

test('a foreign URL after an interrupted restore, or a user change while active, is left alone', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' });
  const pac = new PacServer(); t.after(() => pac.stop());
  const apply = () => applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run, select: async () => 'Wi-Fi', manageLease: false });
  await apply();
  net.faults['-setautoproxystate off'] = async () => { throw new Error('networksetup failed'); };
  await assert.rejects(clearPacRouting({ pacServer: pac, run: net.run }));
  delete net.faults['-setautoproxystate off'];
  Object.assign(net.actual, { enabled: true, url: 'http://vpn.example/proxy.pac' });
  assert.equal((await clearPacRouting({ pacServer: pac, run: net.run })).status, 'changed_externally');
  assert.deepEqual(net.actual, { enabled: true, url: 'http://vpn.example/proxy.pac' });
  // While routing is active (no restore begun), the user re-enabling the prior PAC is their change.
  Object.assign(net.actual, { enabled: false, url: 'http://corp.example/proxy.pac' });
  await apply();
  Object.assign(net.actual, { enabled: true, url: 'http://corp.example/proxy.pac' });
  assert.equal((await clearPacRouting({ pacServer: pac, run: net.run })).status, 'changed_externally');
  assert.deepEqual(net.actual, { enabled: true, url: 'http://corp.example/proxy.pac' });
});

// Item 3: the rollback runs with its own budget.
test('rollback after an aborted apply still restores the prior PAC', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: 'http://corp.example/proxy.pac' });
  const pac = new PacServer(); t.after(() => pac.stop());
  const abort = new AbortController();
  net.faults['-setautoproxystate on'] = async () => { abort.abort(); };
  await assert.rejects(applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run,
    select: async () => 'Wi-Fi', manageLease: false, signal: abort.signal }), { name: 'AbortError' });
  assert.deepEqual(net.actual, { enabled: false, url: 'http://corp.example/proxy.pac' });
  assert.equal((await readState()).routing_active, false);
  assert.equal(pac.server, null);
});

test('rollback after a spent deadline still restores the prior PAC', async t => {
  await clearState();
  const net = fakeNetwork({ enabled: false, url: '' });
  const pac = new PacServer(); t.after(() => pac.stop());
  net.faults['-setautoproxystate on'] = () => new Promise(r => setTimeout(r, 400));
  await assert.rejects(applyPacRouting({ domains: ['api.example.com'], pacPort: 0, proxyPort: 8080, pacServer: pac, run: net.run,
    select: async () => 'Wi-Fi', manageLease: false, deadline: performance.now() + 300 }), { code: 'ROUTING_COMMAND_TIMEOUT' });
  assert.deepEqual(net.actual, { enabled: false, url: '' });
  assert.equal((await readState()).routing_active, false);
});

// Item 4: timers survive sleep.
for (const [name, make] of [['in-process', timers => new PacServer(timers)], ['guardian', timers => new ExternalPacServer({ ...timers, log: () => {} })]]) {
  test(`${name} lease checks the wall clock in short steps`, async () => {
    const timers = fakeTimers(1_000_000); let restored = 0;
    const server = make(timers);
    server.setLease(3_600_000, async () => { restored++; });
    assert.deepEqual(timers.delays(), [LEASE_CHECK_MS]);
    assert.equal(LEASE_CHECK_MS <= 30000, true);
    timers.advance(10_000); timers.fire();            // fired early: re-armed, nothing restored
    assert.equal(restored, 0); assert.equal(timers.timers.size, 1);
    timers.advance(7_200_000); timers.fire();         // the Mac slept past the expiry
    await new Promise(r => setImmediate(r));
    assert.equal(restored, 1); assert.equal(server.leaseTimer, null);
    server.setLease(1000, async () => { restored++; });
    assert.deepEqual(timers.delays(), [1000]);
    await server.stop();
    assert.equal(timers.timers.size, 0, 'stop clears the lease');
  });
}

test('claim expiry is re-checked against the clock and not stretched by sleep', async t => {
  await clearState();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'routing-hardening-claims-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const timers = fakeTimers(Date.now());
  const net = fakeNetwork(), pac = new PacServer(); t.after(() => pac.stop());
  const controller = createRoutingController({ claims: createRoutingClaimsStore({ directory, now: timers.now }),
    pacServer: pac, proxyPort: 8080, pacPort: 0, now: timers.now, run: net.run, select: async () => 'Wi-Fi',
    setTimer: timers.setTimer, clearTimer: timers.clearTimer, record: async () => {} });
  t.after(() => controller.stop());
  await controller.set({ client_id: 'a', domains: ['a.test'], durationSeconds: 3600 });
  assert.equal(net.actual.enabled, true);
  assert.deepEqual(timers.delays(), [LEASE_CHECK_MS]);
  timers.advance(LEASE_CHECK_MS); await timers.fire();       // early: re-armed only
  assert.equal(timers.timers.size, 1);
  assert.equal((await controller.status()).claims.length, 1);
  assert.equal(net.actual.enabled, true);
  timers.advance(2 * 3600 * 1000); await timers.fire();     // woke after the claim expired
  assert.equal(net.actual.enabled, false);
  assert.equal((await controller.status()).active, false);
  controller.stop(); assert.equal(timers.timers.size, 0);
});

function guardianFixture({ livenessFile = false } = {}) {
  let clock = 0, stopped = 0;
  const tick = createGuardian({ read: async () => ({ pid: 123, runtime_role: 'daemon', runtime_entry: '/nope' }), readPid: async () => 123,
    isAlive: () => true, handshake: async () => ({ controlUrl: 'local', token: 'test' }), probe: async () => false,
    loadavg: () => [0], cores: () => 4, liveness: async () => null, livenessExists: async () => livenessFile,
    now: () => clock, signal: () => { stopped++; }, intent: async () => {}, record: async () => {}, log: () => {},
    run: async () => ({ stdout: '' }), sleepGapMs: 30000 });
  return { tick, at: ms => { clock = ms; }, stopped: () => stopped };
}
for (const livenessFile of [false, true]) test(`guardian does not count a Mac sleep as failure (liveness file ${livenessFile})`, async () => {
  const f = guardianFixture({ livenessFile });
  f.at(0); assert.equal((await f.tick()).action, 'waiting_for_health');
  f.at(3000); assert.equal((await f.tick()).action, 'waiting_for_health');
  const woke = 3000 + 2 * 3600 * 1000;
  f.at(woke); assert.equal((await f.tick()).action, 'waiting_for_health', 'sleep is not failure time');
  for (let ms = woke + 3000; ms < woke + 30000; ms += 3000) { f.at(ms); assert.equal((await f.tick()).action, 'waiting_for_health'); }
  // Real failure after waking is still acted on; verification refuses an unowned pid.
  f.at(woke + 30000); assert.equal((await f.tick()).action, 'unverified_owner_preserved');
  assert.equal(f.stopped(), 0);
});
