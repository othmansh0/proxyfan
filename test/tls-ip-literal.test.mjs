// HTTPS to an IP-literal host. Real sockets on 127.0.0.1 only: a local TLS
// origin with its own throwaway certificate, the engine on port 0, and a
// throwaway CA in a temporary ProxyFan home.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { once } from 'node:events';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as mockttp from 'mockttp';

process.env.PROXYFAN_HOME = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-tls-ip-literal-'));
const { ProxyEngine, ensureCA } = await import('../src/lib/proxy.mjs');
const { AppProxyGateway } = await import('../src/lib/app-gateway.mjs');
const { makeTools, INTERNAL_ROUTING_CONTROL } = await import('../src/lib/tools.mjs');
const { PacServer } = await import('../src/lib/pac.mjs');
const { setSimulatorCommandRunnerForTests } = await import('../src/lib/sim.mjs');

// Nothing here may reach a real Simulator or change Mac networking.
setSimulatorCommandRunnerForTests(async (file, args) => { throw new Error(`real command refused in test: ${file} ${args.join(' ')}`); });
const fakeNetworksetup = async (_file, [command]) => ({ stdout: command === '-getautoproxyurl' ? 'URL: (null)\nEnabled: No\n' : 'Enabled: No\n' });

const ORIGIN = await mockttp.generateCACertificate({ subject: { commonName: 'ProxyFan IP-literal test origin' } });
const fingerprint = (pem) => new crypto.X509Certificate(pem).fingerprint256;

async function tlsOrigin(t, host = '127.0.0.1') {
  const server = tls.createServer({ key: ORIGIN.key, cert: ORIGIN.cert }, (socket) => {
    socket.on('error', () => {});
    socket.on('data', (data) => socket.write(`echo:${data}`));
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, host, resolve); });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return server.address().port;
}

// CONNECT through a proxy, then a TLS handshake without SNI (as for any IP
// literal, RFC 6066). Returns the certificate the client was shown and the
// reply to one round trip.
async function tunnel(proxyPort, authority, { servername } = {}) {
  const raw = net.connect(proxyPort, '127.0.0.1');
  raw.on('error', () => {});
  await once(raw, 'connect');
  raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
  const [head] = await once(raw, 'data');
  assert.match(head.toString(), /^HTTP\/1\.1 200/);
  const secure = tls.connect({ socket: raw, rejectUnauthorized: false, ...(servername ? { servername } : {}) });
  secure.on('error', () => {});
  await once(secure, 'secureConnect');
  const peer = secure.getPeerX509Certificate();
  secure.write('ping');
  const reply = await Promise.race([once(secure, 'data').then(([data]) => data.toString()),
    new Promise((resolve) => setTimeout(() => resolve(null), 1500))]);
  secure.destroy();
  raw.destroy();
  return { peer, reply };
}

async function settled(engine) {
  for (let i = 0; i < 50 && ![...engine.flows.values()].some((flow) => flow.tls === 'passthrough'); i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  await Promise.all([...engine.captureWork.values()]);
}

async function startEngine(t, options = {}) {
  const engine = new ProxyEngine({ sessionId: `ip-literal-${crypto.randomUUID()}` });
  await engine.start({ port: 0, ...options });
  t.after(() => engine.stop());
  return engine;
}

test('pin: mockttp 4.x shows a no-SNI IP-literal CONNECT the CN=localhost leaf, without an iPAddress SAN', async (t) => {
  const { keyPath, certPath } = await ensureCA();
  const server = mockttp.getLocal({ https: { keyPath, certPath }, recordTraffic: false });
  await server.start();
  t.after(() => server.stop());
  await server.forAnyRequest().thenReply(200, 'intercepted');
  const originPort = await tlsOrigin(t);
  const { peer } = await tunnel(server.port, `127.0.0.1:${originPort}`);
  assert.match(peer.subject, /CN=localhost/);
  assert.doesNotMatch(peer.subjectAltName ?? '', /IP Address/);
  assert.notEqual(peer.fingerprint256, fingerprint(ORIGIN.cert));
});

test('an IPv4-literal CONNECT on the proxy port is tunnelled to the origin and recorded as passthrough', async (t) => {
  const engine = await startEngine(t);
  const originPort = await tlsOrigin(t);
  const { peer, reply } = await tunnel(engine.port, `127.0.0.1:${originPort}`);
  assert.equal(peer.fingerprint256, fingerprint(ORIGIN.cert), 'the client sees the origin\'s own certificate');
  assert.equal(reply, 'echo:ping');
  await settled(engine);
  const stubs = [...engine.flows.values()].filter((flow) => flow.tls === 'passthrough');
  assert.equal(stubs.length, 1);
  assert.equal(stubs[0].reason, 'ip_literal_unsupported');
  assert.equal(stubs[0].request.method, 'CONNECT');
  assert.equal(stubs[0].request.hostname, '127.0.0.1');
  assert.equal(stubs[0].request.url, `https://127.0.0.1:${originPort}`);
  assert.equal(stubs[0].response, null);
  const stored = await engine.getDurableFlow(stubs[0].id);
  assert.equal(stored?.reason, 'ip_literal_unsupported');
});

test('an IPv4-literal CONNECT from the selected app through the app gateway is tunnelled and attributed to the capture', async (t) => {
  const engine = await startEngine(t);
  const gateway = new AppProxyGateway({ proxyPort: engine.port, classify: async () => 'selected' });
  await gateway.start(0);
  t.after(() => gateway.stop());
  engine.appRoute = { isRouted: (port) => gateway.isRouted(port), inScope: () => true,
    attribution: () => ({ owner_client: 'client-a', owner_task: 'task-a', device_udid: 'SIM-1', attribution: 'app' }) };
  const originPort = await tlsOrigin(t);
  const { peer, reply } = await tunnel(gateway.port, `127.0.0.1:${originPort}`);
  assert.equal(peer.fingerprint256, fingerprint(ORIGIN.cert));
  assert.equal(reply, 'echo:ping');
  await settled(engine);
  const [stub] = [...engine.flows.values()].filter((flow) => flow.tls === 'passthrough');
  assert.equal(stub?.reason, 'ip_literal_unsupported');
  assert.equal(stub.attribution, 'app');
  assert.equal(stub.device_udid, 'SIM-1');
  assert.equal(stub.owner_client, 'client-a');
});

test('hostname CONNECTs are still intercepted, and configured passthrough hosts still work', async (t) => {
  const engine = await startEngine(t, { tlsPassthrough: ['passthrough.test'] });
  const originPort = await tlsOrigin(t);
  const { peer } = await tunnel(engine.port, `localhost:${originPort}`, { servername: 'localhost' });
  assert.notEqual(peer.fingerprint256, fingerprint(ORIGIN.cert), 'a hostname is intercepted with a ProxyFan leaf');
  assert.match(peer.subjectAltName ?? '', /DNS:localhost/);
  assert.deepEqual(engine.tlsPassthrough, ['passthrough.test'], 'the operator\'s list is reported unchanged');
  await Promise.all([...engine.captureWork.values()]);
  assert.equal([...engine.flows.values()].filter((flow) => flow.tls === 'passthrough').length, 0);
});

test('IP-literal flows are not recorded while recording is paused', async (t) => {
  const engine = await startEngine(t);
  engine.recording = false;
  const originPort = await tlsOrigin(t);
  const { peer } = await tunnel(engine.port, `127.0.0.1:${originPort}`);
  assert.equal(peer.fingerprint256, fingerprint(ORIGIN.cert));
  await new Promise((resolve) => setTimeout(resolve, 100));
  await Promise.all([...engine.captureWork.values()]);
  assert.equal(engine.flows.size, 0);
});

test('known gap: an IPv6-literal CONNECT is still intercepted with the CN=localhost leaf (mockttp cannot match it)', async (t) => {
  let originPort;
  try { originPort = await tlsOrigin(t, '::1'); } catch { t.skip('IPv6 loopback unavailable'); return; }
  const engine = await startEngine(t);
  const { peer } = await tunnel(engine.port, `[::1]:${originPort}`);
  assert.match(peer.subject, /CN=localhost/);
  assert.notEqual(peer.fingerprint256, fingerprint(ORIGIN.cert));
});

test('diagnose_ios_capture names the passthrough reason for IP-literal hosts', async (t) => {
  const engine = new ProxyEngine({ sessionId: `ip-literal-${crypto.randomUUID()}` });
  engine.caCertPath = path.join(process.env.PROXYFAN_HOME, 'absent-ca', 'cert.pem');
  const tools = makeTools({ engine, pacServer: new PacServer(), mode: 'daemon', run: fakeNetworksetup, select: async () => 'Fake',
    pacPort: 0, setTimer: () => 1, clearTimer: () => {}, clientRegistry: { isAlive: () => false },
    hostCertificateStatus: async () => ({ trusted: true, ok: true }) });
  t.after(() => tools[INTERNAL_ROUTING_CONTROL].stop());
  const code = 'IP_LITERAL_HOST_NOT_INTERCEPTABLE';
  const v4 = (await tools.diagnose_ios_capture({ hostname: '10.0.0.5' })).findings.find((item) => item.code === code);
  assert.equal(v4?.severity, 'warning');
  assert.deepEqual(v4.details, { reason: 'ip_literal_unsupported', tls: 'passthrough' });
  assert.match(v4.message, /tunnelled without decryption/);
  assert.match(v4.message, /ip_literal_unsupported/);
  assert.match(v4.message, /CA trust is not the cause/);
  for (const hostname of ['[::1]', 'fe80::1']) {
    const v6 = (await tools.diagnose_ios_capture({ hostname })).findings.find((item) => item.code === code);
    assert.deepEqual(v6?.details, { reason: 'ip_literal_unsupported', tls: 'intercepted' }, hostname);
    assert.match(v6.message, /localhost/);
    assert.match(v6.message, /CA trust is not the cause/);
  }
  const named = await tools.diagnose_ios_capture({ hostname: 'api.example.com' });
  assert.equal(named.findings.some((item) => item.code === code), false);
});
