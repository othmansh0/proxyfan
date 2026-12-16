// Read-only PAC hosting independent of the daemon's lifetime.
import { readEnvironment } from './environment.mjs';
import http from 'node:http';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { STATE_DIR } from './config.mjs';
import { buildPacText, PacServer, fetchExistingPac, armLeaseTimer } from './pac.mjs';
import { createRoutingClaimsStore, unionDomains } from './routing-claims.mjs';
import { logLine, errorFields } from './log-line.mjs';

export function createPacHost({ port = 8081, host = '127.0.0.1', directory = STATE_DIR,
  claimsStore = createRoutingClaimsStore({ directory }), readState = async () => {
    try { return JSON.parse(await fs.readFile(path.join(directory, 'state.json'), 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  }, now = Date.now,
} = {}) {
  if (host !== '127.0.0.1') throw new Error('PAC host must bind to loopback');
  let server = null, actualPort = null, cached = null, expires = 0, cachedStamp = null, pending;
  const direct = buildPacText([], '127.0.0.1', 8080);
  // Routing changes rewrite these files atomically. Their identity is part of
  // the cache key: the daemon's own pre-routing probe fetches the PAC just
  // before writing new state, and macOS fetches it right after routing turns
  // on, so a time-only cache served that first fetch a stale DIRECT body.
  const stamp = async () => (await Promise.all(['state.json', 'routing-claims.json'].map(name =>
    fs.stat(path.join(directory, name), { bigint: true }).then(s => `${s.ino}:${s.mtimeNs}:${s.size}`, () => '-')))).join('|');
  async function body() {
    const at = Number(now());
    const current = await stamp();
    if (cached !== null && at < expires && current === cachedStamp) return cached;
    if (pending) return pending;
    pending = (async () => {
      cachedStamp = current;
      let nextExpiry = at + 500;
      try {
        const [claims, state] = await Promise.all([claimsStore.listClaims({ now: at }), readState()]);
        if (claims.corrupt) throw new Error('Corrupt routing claims');
        const live = claims.filter(c => Date.parse(c.expires_at) > at);
        const domains = unionDomains(live);
        // Single-owner routing (app capture, legacy start_proxy) carries its own
        // lease. Serve DIRECT once it lapses, even if the daemon never clears it.
        const leaseEnd = Date.parse(state?.routing_expires_at ?? '');
        const leaseLive = !Number.isFinite(leaseEnd) || leaseEnd > at;
        // Single-owner routing targets the proxy recorded when it was applied;
        // after stop_proxy (proxy_port null) it must not fall back to a port.
        if (state?.routing_active && state.routing_mode !== 'claims' && leaseLive && state.proxy_port != null) {
          domains.push(...(state.domains ?? []));
          if (Number.isFinite(leaseEnd)) nextExpiry = Math.min(nextExpiry, leaseEnd);
        }
        const proxyPort = state?.proxy_port ?? state?.daemon_proxy_port ?? 8080;
        if (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) throw new Error('Invalid proxy port');
        cached = buildPacText([...new Set(domains)], '127.0.0.1', proxyPort);
        nextExpiry = Math.min(nextExpiry, ...live.map(c => Date.parse(c.expires_at)));
      } catch { cached = direct; }
      expires = nextExpiry;
      return cached;
    })().finally(() => { pending = null; });
    return pending;
  }
  return {
    get port() { return actualPort; },
    async start() {
      if (server) return actualPort;
      const srv = http.createServer({ maxHeaderSize: 4096, headersTimeout: 2000,
        requestTimeout: 2000, keepAliveTimeout: 1000, connectionsCheckingInterval: 500 }, (req, res) => {
        res.setHeader('connection', 'close');
        if (req.method !== 'GET' || !['/', '/proxy.pac'].includes(req.url) ||
          req.headers['transfer-encoding'] || (req.headers['content-length'] && req.headers['content-length'] !== '0')) {
          res.writeHead(404); res.end(); return;
        }
        body().then(text => {
          if (res.destroyed) return;
          res.writeHead(200, { 'content-type': 'application/x-ns-proxy-autoconfig', 'cache-control': 'no-store' });
          res.end(text);
        }).catch(() => { res.end(direct); });
      });
      srv.maxHeadersCount = 32;
      srv.setTimeout(2000, socket => socket.destroy());
      await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, host, resolve);
      });
      server = srv; actualPort = srv.address().port;
      return actualPort;
    },
    async stop() {
      if (!server) return;
      const srv = server; server = null; actualPort = null;
      const closed = new Promise(resolve => srv.close(resolve));
      srv.closeAllConnections(); await closed;
    },
  };
}

// 'refused' means nothing listens; anything else is a listener that is slow or odd.
export function probePort(port, { timeoutMs = 750 } = {}) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const finish = (value) => { clearTimeout(timer); socket.destroy(); resolve(value); };
    const timer = setTimeout(() => finish('timeout'), timeoutMs);
    socket.once('connect', () => finish('open'));
    socket.once('error', (error) => finish(error.code === 'ECONNREFUSED' ? 'refused' : 'error'));
  });
}

export class ExternalPacServer {
  constructor({ log = logLine, fetchPac = fetchExistingPac, probe = probePort,
    now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
    this.port = null; this.server = null; this.leaseTimer = null; this.log = log;
    this.fetchPac = fetchPac; this.probe = probe; this.timers = { now, setTimer, clearTimer };
  }
  async start(port) {
    const existing = await this.fetchPac(port, { maxBytes: 128 * 1024 });
    if (existing?.status !== 200 || !existing.matches ||
      !existing.content_type?.startsWith('application/x-ns-proxy-autoconfig')) {
      // No answer: tell an empty port apart from a guardian that answered too slowly.
      const reason = existing ? 'foreign' : await this.probe(port) === 'refused' ? 'absent' : 'unresponsive';
      throw Object.assign(new Error(`Guardian PAC host unavailable on 127.0.0.1:${port}`), { code: 'PAC_HOST_UNAVAILABLE', reason,
        diagnostics: existing ?? undefined, ...(reason === 'unresponsive' ? { retryable: true } : {}) });
    }
    this.port = port;
    return port;
  }
  async stop() { this.timers.clearTimer(this.leaseTimer); this.leaseTimer = null; this.port = null; }
  setBody() {}
  // The guardian serves the PAC, but the daemon owns networksetup and must
  // still restore it when a single-owner routing lease ends.
  setLease(ms, restore) {
    armLeaseTimer(this, ms, () => {
      Promise.resolve().then(restore).catch((error) => this.log('daemon', 'routing lease cleanup failed', errorFields(error)));
    }, this.timers);
  }
}

// Only launchd daemon mode opts in. Every start re-resolves the host, retaining
// the body for the explicitly logged in-process fallback, which is used only
// when nothing listens on the port. A slow guardian gets a bounded retry.
export function createDaemonPacServer({ env = process.env, log = logLine, retryDelaysMs = [250, 500],
  wait = ms => delay(ms), externalOptions = {} } = {}) {
  if (readEnvironment('PROXYFAN_PAC_HOST', env) !== 'guardian') return new PacServer();
  const external = new ExternalPacServer(externalOptions);
  let active = external, body = '';
  // A switch retires the previous adapter's lease; its caller arms a new one.
  const use = async (next) => { if (active !== next) { const previous = active; active = next; await previous.stop(); } return next.port; };
  return {
    get port() { return active.port; },
    get server() { return active.server; },
    get leaseTimer() { return active.leaseTimer; },
    set leaseTimer(value) { active.leaseTimer = value; },
    setBody(value) { body = value; active.setBody(value); },
    setLease(...args) { active.setLease(...args); },
    async start(port) {
      // The fallback still holds the port, so no guardian can be serving it.
      if (active !== external && active.server) return active.port;
      for (let attempt = 0; ; attempt++) {
        try { await external.start(port); return await use(external); }
        catch (error) {
          if (error.code !== 'PAC_HOST_UNAVAILABLE') throw error;
          if (error.reason === 'unresponsive') {
            if (attempt < retryDelaysMs.length) { await wait(retryDelaysMs[attempt]); continue; }
            throw Object.assign(error, { message: `Guardian PAC host on 127.0.0.1:${port} did not answer in time.`, retryable: true,
              recovery: 'Retry shortly. If it persists, run `npx --yes proxyfan@latest doctor` to check the guardian.' });
          }
          if (error.reason === 'foreign') {
            throw Object.assign(new Error(`PAC port :${port} is held by another process that is not the guardian PAC host. Free the port or pass a different pac_port.`),
              { code: 'PAC_PORT_BUSY', diagnostics: error.diagnostics });
          }
          log('daemon', 'guardian PAC host unavailable; using in-process fallback', { port, ...errorFields(error) });
          const fallback = new PacServer(); fallback.setBody(body);
          await fallback.start(port);
          return await use(fallback);
        }
      }
    },
    stop: () => active.stop(),
  };
}
