// Read-only PAC hosting independent of the daemon's lifetime.
import { readEnvironment } from './environment.mjs';
import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { STATE_DIR } from './config.mjs';
import { buildPacText, PacServer, fetchExistingPac } from './pac.mjs';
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

export class ExternalPacServer {
  constructor({ log = logLine } = {}) { this.port = null; this.server = null; this.leaseTimer = null; this.log = log; }
  async start(port) {
    const existing = await fetchExistingPac(port, { maxBytes: 128 * 1024 });
    if (existing?.status !== 200 || !existing.matches ||
      !existing.content_type?.startsWith('application/x-ns-proxy-autoconfig')) {
      throw Object.assign(new Error(`Guardian PAC host unavailable on 127.0.0.1:${port}`), { code: 'PAC_HOST_UNAVAILABLE' });
    }
    this.port = port;
    return port;
  }
  async stop() { clearTimeout(this.leaseTimer); this.leaseTimer = null; this.port = null; }
  setBody() {}
  // The guardian serves the PAC, but the daemon owns networksetup and must
  // still restore it when a single-owner routing lease ends.
  setLease(ms, restore) {
    clearTimeout(this.leaseTimer);
    this.leaseTimer = setTimeout(() => {
      this.leaseTimer = null;
      Promise.resolve().then(restore).catch((error) => this.log('daemon', 'routing lease cleanup failed', errorFields(error)));
    }, ms);
    this.leaseTimer.unref?.();
  }
}

// Only launchd daemon mode opts in. Resolve the host on first routing use,
// retaining the body for the explicitly logged in-process fallback.
export function createDaemonPacServer({ env = process.env, log = logLine } = {}) {
  if (readEnvironment('PROXYFAN_PAC_HOST', env) !== 'guardian') return new PacServer();
  let active = new ExternalPacServer(), body = '', firstUse = true;
  return {
    get port() { return active.port; },
    get server() { return active.server; },
    get leaseTimer() { return active.leaseTimer; },
    set leaseTimer(value) { active.leaseTimer = value; },
    setBody(value) { body = value; active.setBody(value); },
    setLease(...args) { active.setLease(...args); },
    async start(port) {
      try { return await active.start(port); }
      catch (error) {
        if (!firstUse || error.code !== 'PAC_HOST_UNAVAILABLE') throw error;
        log('daemon', 'guardian PAC host unavailable; using in-process fallback', { port, ...errorFields(error) });
        active = new PacServer(); active.setBody(body);
        return await active.start(port);
      } finally { firstUse = false; }
    },
    stop: () => active.stop(),
  };
}
