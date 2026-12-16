import { drainServer, defaultDrainMs, trackServer, limitedLog } from './drain.mjs';
import { increment } from './metrics.mjs';
import { logLine } from './log-line.mjs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

// CONNECT uses authority-form (`host:port` or `[v6]:port`). Parse it directly:
// WHATWG URL drops a scheme-default port, which turned `host:80` into 443.
export function destination(authority) {
  const match = /^(?:\[([0-9a-f:.]+)\]|([^\s/?#@:[\]]+))(?::(\d{1,5}))?$/i.exec(String(authority ?? ''));
  const port = match?.[3] === undefined ? 443 : Number(match[3]);
  if (!match || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid CONNECT target.');
  return { host: match[1] ?? match[2], port };
}

const bareHost = (hostname) => hostname.replace(/^\[|\]$/g, '');
// The gateway carries every proxy-aware Mac connection while app capture is on,
// so it needs more headroom than the per-capture engine bound.
export const GATEWAY_MAX_CONNECTIONS = 1024;
// A tunnel is idle once the upstream answered and nothing moved for this long.
const TUNNEL_QUIET_MS = 250;

function requestHead(request, url = request.url) {
  const headers = [];
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (/^proxy-authorization$/i.test(request.rawHeaders[index])) continue;
    headers.push(`${request.rawHeaders[index]}: ${request.rawHeaders[index + 1]}`);
  }
  return `${request.method} ${url} HTTP/${request.httpVersion}\r\n${headers.join('\r\n')}\r\n\r\n`;
}

export class AppProxyGateway {
  constructor({ proxyPort, classify }) {
    this.dropLog = limitedLog('gateway', 'connection dropped');
    this.proxyPort = proxyPort;
    this.classify = classify;
    this.server = null;
    this.port = null;
    this.sockets = new Set();
    this.tunnels = new Set();
    this.identities = new WeakMap();
    // Local ports of gateway->engine connections that carry selected-app
    // traffic, mapped to the socket that owns each port now. The engine uses
    // them to attribute those flows to the capture.
    this.routedPorts = new Map();
    this.routedSockets = new WeakSet();
    this.counts = { selected: 0, other: 0, unknown: 0 };
    this.httpAgent = new http.Agent({ keepAlive: true });
    this.httpsAgent = new https.Agent({ keepAlive: true });
  }

  async start(port = 8080) {
    if (this.server) throw new Error('App capture gateway is already running.');
    const server = http.createServer((request, response) => {
      void this.forwardHttp(request, response).catch(() => {
        if (!response.headersSent) response.writeHead(502);
        response.end();
      });
    });
    this.drainTracking = trackServer(server);
    server.maxConnections = GATEWAY_MAX_CONNECTIONS;
    server.on('drop', () => { increment('gateway.connections_dropped'); this.dropLog({}); });
    server.on('connection', (socket) => this.track(socket));
    server.on('connect', (request, socket, head) => {
      void this.forwardTunnel(request, socket, head).catch(() => socket.destroy());
    });
    server.on('upgrade', (request, socket, head) => {
      void this.forwardUpgrade(request, socket, head).catch(() => socket.destroy());
    });
    server.on('clientError', (_error, socket) => socket.destroy());
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', resolve);
    });
    this.server = server;
    this.port = server.address().port;
    return this.port;
  }

  track(socket) {
    this.sockets.add(socket);
    socket.once('close', () => this.sockets.delete(socket));
    socket.on('error', () => {});
  }

  // Tunnels are opaque: one counts as in flight while the client's last bytes
  // are unanswered or bytes are still moving. Call where the pipes start.
  trackTunnel(socket, upstream) {
    const tunnel = { socket, upstream, from: 'upstream', at: Date.now() };
    this.tunnels.add(tunnel);
    socket.on('data', () => { tunnel.from = 'client'; tunnel.at = Date.now(); });
    upstream.on('data', () => { tunnel.from = 'upstream'; tunnel.at = Date.now(); });
    socket.once('close', () => this.tunnels.delete(tunnel));
    upstream.once('close', () => this.tunnels.delete(tunnel));
  }

  closeIdleTunnels() {
    for (const tunnel of this.tunnels) {
      if (tunnel.from !== 'upstream' || Date.now() - tunnel.at < TUNNEL_QUIET_MS) continue;
      this.tunnels.delete(tunnel);
      tunnel.socket.destroy(); tunnel.upstream.destroy();
    }
  }

  // Register before the first byte is written: the engine reads the request in
  // a later I/O turn of this same process, so the port is always known first.
  markRouted(socket) {
    if (this.routedSockets.has(socket)) return;
    this.routedSockets.add(socket);
    const add = () => {
      const port = socket.localPort;
      if (!port) return;
      this.routedPorts.set(port, socket);
      // A port can be reused by a newer connection before this one's close
      // event runs: only the current owner removes the entry.
      socket.once('close', () => { if (this.routedPorts.get(port) === socket) this.routedPorts.delete(port); });
    };
    if (socket.localPort) add(); else socket.once('connect', add);
  }

  isRouted(port) { return this.routedPorts.has(port); }

  identity(socket) {
    if (!this.identities.has(socket)) {
      const result = Promise.resolve().then(() => this.classify(socket)).catch(() => 'unknown').then((identity) => {
        const known = ['selected', 'other'].includes(identity) ? identity : 'unknown';
        this.counts[known] += 1;
        return known;
      });
      this.identities.set(socket, result);
    }
    return this.identities.get(socket);
  }

  async forwardHttp(request, response) {
    const selected = await this.identity(request.socket) === 'selected';
    if (!this.server || request.destroyed) return;
    const url = new URL(request.url);
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Unsupported proxy protocol.');
    const headers = { ...request.headers };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];
    const transport = selected || url.protocol === 'http:' ? http : https;
    const target = selected
      ? { hostname: '127.0.0.1', port: this.proxyPort, path: request.url }
      : { hostname: bareHost(url.hostname), port: url.port || undefined, path: url.pathname + url.search };
    const upstream = transport.request({ ...target, method: request.method, headers,
      agent: transport === http ? this.httpAgent : this.httpsAgent }, (received) => {
      response.writeHead(received.statusCode ?? 502, received.rawHeaders);
      received.pipe(response);
      received.on('error', () => response.destroy());
    });
    if (selected) upstream.once('socket', (socket) => this.markRouted(socket));
    upstream.on('error', () => {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    });
    request.once('aborted', () => upstream.destroy());
    response.once('close', () => { if (!response.writableFinished) upstream.destroy(); });
    request.pipe(upstream);
  }

  async forwardTunnel(request, socket, head) {
    const selected = await this.identity(socket) === 'selected';
    if (!this.server || socket.destroyed) return;
    const target = selected ? { host: '127.0.0.1', port: this.proxyPort } : destination(request.url);
    const upstream = net.connect(target);
    if (selected) this.markRouted(upstream);
    this.track(upstream);
    upstream.setTimeout(15_000, () => upstream.destroy());
    upstream.once('connect', () => {
      upstream.setTimeout(0);
      if (selected) upstream.write(requestHead(request));
      else socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      this.trackTunnel(socket, upstream);
      socket.pipe(upstream).pipe(socket);
    });
    upstream.once('error', () => socket.destroy());
    socket.once('close', () => upstream.destroy());
    upstream.once('close', () => socket.destroy());
  }

  async forwardUpgrade(request, socket, head) {
    const selected = await this.identity(socket) === 'selected';
    if (!this.server || socket.destroyed) return;
    const url = new URL(request.url);
    if (!['ws:', 'http:'].includes(url.protocol)) throw new Error('Unsupported WebSocket proxy target.');
    const target = selected
      ? { host: '127.0.0.1', port: this.proxyPort }
      : { host: bareHost(url.hostname), port: Number(url.port || 80) };
    const upstream = net.connect(target);
    if (selected) this.markRouted(upstream);
    this.track(upstream);
    upstream.once('connect', () => {
      upstream.write(requestHead(request, selected ? request.url : url.pathname + url.search));
      if (head.length) upstream.write(head);
      this.trackTunnel(socket, upstream);
      socket.pipe(upstream).pipe(socket);
    });
    upstream.once('error', () => socket.destroy());
    socket.once('close', () => upstream.destroy());
    upstream.once('close', () => socket.destroy());
  }

  status() {
    const attribution = this.classify.status?.() ?? null;
    return { port: this.port, connections: { ...this.counts },
      attribution,
      coverage_degraded: attribution?.coverage === 'degraded',
      unknown_connections: 'Passed through without inspection or storage. These are capture omissions, not persistence drops.' };
  }

  async stop({ graceMs = defaultDrainMs() } = {}) {
    if (!this.server) return;
    const server = this.server;
    // Idle keep-alive connections (drainServer) and idle tunnels close at once;
    // only requests and tunnels in flight get the grace period.
    this.closeIdleTunnels();
    const idleTimer = setInterval(() => this.closeIdleTunnels(), 50);
    let summary;
    try { summary = await drainServer(server, { graceMs, sockets: this.sockets, responses: this.drainTracking.responses }); }
    finally { clearInterval(idleTimer); }
    logLine('gateway', 'drain completed', summary);
    this.server = null;
    this.port = null;
    this.routedPorts.clear();
    this.drainTracking.dispose();
    this.dropLog.flush();
    this.httpAgent.destroy();
    this.httpsAgent.destroy();
  }
}
