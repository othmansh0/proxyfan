import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.PROXYFAN_HOME = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-app-gateway-'));
const { ProxyEngine } = await import('../src/lib/proxy.mjs');
const { AppProxyGateway } = await import('../src/lib/app-gateway.mjs');

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server.address().port;
}

function request(port, url) {
  return new Promise((resolve, reject) => {
    const outgoing = http.get({ host: '127.0.0.1', port, path: url,
      headers: { connection: 'close', 'proxy-authorization': 'must-not-reach-origin' } }, (response) => {
      const chunks = [];
      response.on('data', (data) => chunks.push(data));
      response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString() }));
    });
    outgoing.on('error', reject);
    outgoing.setTimeout(5000, () => outgoing.destroy(new Error('request timed out')));
  });
}

test('only positively identified app HTTP traffic enters capture storage', async (t) => {
  const origin = http.createServer((req, res) => {
    assert.equal(req.headers['proxy-authorization'], undefined);
    res.end('origin-response');
  });
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  for (const identity of ['selected', 'other', 'unknown']) {
    const engine = new ProxyEngine({ sessionId: identity });
    await engine.start({ port: 0 });
    const gateway = new AppProxyGateway({ proxyPort: engine.port, classify: async () => identity });
    await gateway.start(0);
    try {
      const result = await request(gateway.port, `http://127.0.0.1:${originPort}/${identity}`);
      assert.equal(result.status, 200);
      assert.equal(result.body, 'origin-response');
      await Promise.all([...engine.captureWork.values()]);
      assert.equal(engine.flows.size, identity === 'selected' ? 1 : 0);
      assert.equal(gateway.status().connections[identity], 1);
    } finally {
      await gateway.stop();
      await engine.stop();
    }
  }
});

test('unselected and unattributed CONNECT streams remain opaque and bypass interception', async (t) => {
  const origin = net.createServer((socket) => socket.pipe(socket));
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  const capture = net.createServer(() => assert.fail('Unselected TLS must never reach interception'));
  const capturePort = await listen(capture);
  t.after(() => new Promise((resolve) => capture.close(resolve)));
  for (const identity of ['other', 'unknown']) {
    const gateway = new AppProxyGateway({ proxyPort: capturePort, classify: async () => identity });
    await gateway.start(0);
    const socket = net.connect(gateway.port, '127.0.0.1');
    socket.on('error', () => {});
    await once(socket, 'connect');
    const connected = once(socket, 'data');
    socket.write(`CONNECT 127.0.0.1:${originPort} HTTP/1.1\r\nHost: 127.0.0.1:${originPort}\r\n\r\n`);
    assert.match((await connected)[0].toString(), /200 Connection Established/);
    const opaque = Buffer.from([22, 3, 3, 0, 4, 0, 255, 128, 42]);
    const echoed = once(socket, 'data');
    socket.write(opaque);
    assert.deepEqual((await echoed)[0], opaque);
    socket.destroy();
    await gateway.stop();
  }
});

test('attribution failure passes HTTP through without capture', async (t) => {
  const origin = http.createServer((_req, res) => res.end('available'));
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  const gateway = new AppProxyGateway({ proxyPort: 1, classify: async () => { throw new Error('Permission denied'); } });
  await gateway.start(0);
  t.after(() => gateway.stop());
  assert.equal((await request(gateway.port, `http://127.0.0.1:${originPort}/`)).body, 'available');
  assert.equal(gateway.status().connections.unknown, 1);
});

// Many requests over one keep-alive client connection (Mac apps keep theirs
// open): no socket collects a close listener per request or per re-emit.
test('keep-alive traffic through the gateway keeps close listeners bounded and emits no MaxListenersExceededWarning', async (t) => {
  const warnings = [];
  const onWarning = (warning) => { if (warning.name === 'MaxListenersExceededWarning') warnings.push(warning); };
  process.on('warning', onWarning);
  t.after(() => process.off('warning', onWarning));
  const origin = http.createServer((_req, res) => res.end('ok'));
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  for (const identity of ['selected', 'other']) {
    const engine = new ProxyEngine({ sessionId: `keepalive-${identity}` });
    await engine.start({ port: 0 });
    const gateway = new AppProxyGateway({ proxyPort: engine.port, classify: async () => identity });
    await gateway.start(0);
    try {
      const sequential = async (agent, path, count = 22) => {
        for (let i = 0; i < count; i++) {
          await new Promise((resolve, reject) => {
            const outgoing = http.request({ host: '127.0.0.1', port: gateway.port, path: `${path}${i}`, agent }, (response) => {
              response.resume(); response.on('end', resolve);
            });
            outgoing.on('error', reject); outgoing.end();
          });
        }
      };
      // Proxy-form HTTP over one keep-alive connection to the gateway.
      const proxied = new http.Agent({ keepAlive: true, maxSockets: 1 });
      let client;
      proxied.createConnection = (options) => client = net.connect(options.port, options.host);
      await sequential(proxied, `http://127.0.0.1:${originPort}/proxied-`);
      assert.ok(client.listenerCount('close') <= 4, `${identity}: client socket ${client.listenerCount('close')}`);
      proxied.destroy();
      // Plain HTTP inside one CONNECT tunnel, kept alive for every request.
      const tunnel = net.connect(gateway.port, '127.0.0.1');
      await once(tunnel, 'connect');
      tunnel.write(`CONNECT 127.0.0.1:${originPort} HTTP/1.1\r\nHost: 127.0.0.1:${originPort}\r\n\r\n`);
      await once(tunnel, 'data');
      const tunnelled = new http.Agent({ keepAlive: true, maxSockets: 1 });
      tunnelled.createConnection = () => tunnel;
      const sequentialTunnel = async () => {
        for (let i = 0; i < 22; i++) {
          await new Promise((resolve, reject) => {
            const outgoing = http.request({ host: '127.0.0.1', port: originPort, path: `/tunnelled-${i}`, agent: tunnelled }, (response) => {
              response.resume(); response.on('end', resolve);
            });
            outgoing.on('error', reject); outgoing.end();
          });
        }
      };
      await sequentialTunnel();
      for (const socket of [...engine.captureSockets.values(), ...gateway.sockets]) {
        assert.ok(socket.listenerCount('close') <= 9, `${identity}: ${socket.localPort}->${socket.remotePort} has ${socket.listenerCount('close')} close listeners`);
      }
      tunnelled.destroy(); tunnel.destroy();
    } finally {
      await gateway.stop({ graceMs: 0 });
      await engine.stop();
    }
  }
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(warnings.map((warning) => warning.message), []);
});

// Mac apps keep idle keep-alive connections and HTTPS tunnels open; ending
// app capture must not wait the whole grace period for them.
async function connectTunnel(gatewayPort, targetPort) {
  const socket = net.connect(gatewayPort, '127.0.0.1');
  socket.on('error', () => {});
  await once(socket, 'connect');
  const established = once(socket, 'data');
  socket.write(`CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`);
  assert.match((await established)[0].toString(), /200 Connection Established/);
  return socket;
}

test('gateway stop closes idle keep-alive connections and idle tunnels at once', async (t) => {
  const origin = http.createServer((_req, res) => res.end('ok'));
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  const echo = net.createServer((socket) => { socket.on('error', () => {}); socket.pipe(socket); });
  const echoPort = await listen(echo);
  t.after(() => new Promise((resolve) => echo.close(resolve)));
  const gateway = new AppProxyGateway({ proxyPort: 1, classify: async () => 'other' });
  await gateway.start(0);
  const agent = new http.Agent({ keepAlive: true });
  t.after(() => agent.destroy());
  await new Promise((resolve) => http.get({ host: '127.0.0.1', port: gateway.port, path: `http://127.0.0.1:${originPort}/`, agent },
    (response) => { response.resume(); response.on('end', resolve); }));
  // An answered tunnel: the client wrote, the upstream echoed, then silence.
  const tunnel = await connectTunnel(gateway.port, echoPort);
  const answered = once(tunnel, 'data');
  tunnel.write('ping');
  await answered;
  const started = Date.now();
  await gateway.stop({ graceMs: 5000 });
  assert.ok(Date.now() - started < 1000, `stop took ${Date.now() - started} ms`);
  tunnel.resume();
  if (!tunnel.destroyed) await once(tunnel, 'close'); // the gateway closed the idle tunnel
});

test('gateway stop still waits for a request or tunnel in flight, up to the grace', async (t) => {
  let release;
  const origin = http.createServer((_req, res) => { release = () => res.end('late'); });
  const originPort = await listen(origin);
  t.after(() => new Promise((resolve) => { origin.closeAllConnections(); origin.close(resolve); }));
  const silent = net.createServer((socket) => { socket.on('error', () => {}); socket.resume(); }); // reads, never answers
  const silentPort = await listen(silent);
  t.after(() => new Promise((resolve) => silent.close(resolve)));
  // An HTTP request in flight finishes before the gateway stops.
  const gateway = new AppProxyGateway({ proxyPort: 1, classify: async () => 'other' });
  await gateway.start(0);
  const response = new Promise((resolve) => http.get({ host: '127.0.0.1', port: gateway.port, path: `http://127.0.0.1:${originPort}/` },
    (received) => { let body = ''; received.on('data', (data) => body += data); received.on('end', () => resolve(body)); }));
  while (!release) await new Promise((resolve) => setTimeout(resolve, 5));
  const stopping = gateway.stop({ graceMs: 5000 });
  setTimeout(() => release(), 300);
  const started = Date.now();
  assert.equal(await response, 'late');
  await stopping;
  assert.ok(Date.now() - started >= 250, 'stop waited for the response');
  // A tunnel whose client wrote and is still waiting for an answer keeps the grace.
  const second = new AppProxyGateway({ proxyPort: 1, classify: async () => 'other' });
  await second.start(0);
  const tunnel = await connectTunnel(second.port, silentPort);
  tunnel.write('request awaiting an answer');
  await new Promise((resolve) => setTimeout(resolve, 50));
  const begun = Date.now();
  await second.stop({ graceMs: 700 });
  assert.ok(Date.now() - begun >= 600, `stop returned after ${Date.now() - begun} ms`);
});
