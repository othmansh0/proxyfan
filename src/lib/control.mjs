import { readEnvironment } from './environment.mjs';
// Daemon control plane — local HTTP server that lets a separate MCP-server
// process forward tool calls into a long-running daemon. Token-authenticated
// via ~/.proxyfan/handshake.json (0600).
//
// Endpoint shape: POST /rpc with body { tool: "name", args: {...} }
// Returns: { ok: true, result: ... } or { ok: false, error: "..." }
// Auth: Authorization: Bearer <token-from-handshake-json>

import http from 'node:http';
import crypto from 'node:crypto';
import { z } from 'zod';
import { writeHandshake, clearHandshake } from './state.mjs';
import { MCP_TOOLS } from './mcp-contract.mjs';
import { SERVER_VERSION } from './config.mjs';
import { CLIENT_ID_HEADER, PREVIOUS_CLIENT_ID_HEADER, clientIdentityHeaders, normalizeClientId, normalizeTaskId, LEGACY_CLIENT_ID } from './client-identity.mjs';
import { increment, snapshotMetrics } from './metrics.mjs';
import { logLine } from './log-line.mjs';

export const DEFAULT_CONTROL_PORT = 8082;
const MAX_RPC_BYTES = 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_REQUESTS = 32;
const DEFAULT_RATE_LIMIT = 600;
const DEFAULT_RATE_WINDOW_MS = 60_000;
const READ_ONLY_TOOL_NAMES = new Set(MCP_TOOLS.filter((tool) => tool.annotations.readOnlyHint).map((tool) => tool.name));
export const SERIAL_TOOL_NAMES = new Set([
  'acquire_capture_lease', 'release_capture_lease', 'finish_capture_task', 'toggle_recording', 'import_har', 'restart_sim_apps',
  'start_proxy', 'stop_proxy', 'set_proxy_routing', 'clear_proxy_routing',
  'start_app_capture', 'stop_app_capture',
  'setup_host_certificate', 'remove_host_certificate', 'setup_simulator_certificate',
  'rotate_certificate_authority',
  'setup_xcode_preview_certificate', 'trust_ca_on_simulators',
  'verify_simulator_certificate',
  'create_capture_session', 'select_capture_session', 'import_capture_session',
  'purge_capture_session', 'clear_session',
  'create_map_local', 'create_map_remote', 'create_blacklist', 'create_breakpoint',
  'mock_json_response', 'patch_mock_json',
  'create_network_condition', 'create_no_cache_rule', 'capture_to_mock',
  'update_rule', 'set_rule_enabled', 'set_rule_priority', 'reorder_rules',
  'remove_rule', 'clear_rules', 'import_rules',
  'start_sim_watcher', 'stop_sim_watcher', 'start_device_onboarding',
  'stop_device_onboarding', 'create_reverse_proxy', 'remove_reverse_proxy',
  'start_operator_ui', 'stop_operator_ui',
  'upsert_transform_plugin', 'remove_transform_plugin',
  'set_transform_plugin_enabled', 'create_transform_plugin_rule',
  'enable_ssl_proxying', 'reconcile_state', 'kill_orphan_proxy', 'update_capture_session',
]);

export function rpcTimeoutFor(tool, args = {}) {
  const requested = Number.isFinite(args.timeout_ms) ? args.timeout_ms : 30_000;
  if (tool === 'wait_for_flow' || /request|repeat|curl/.test(tool)) return Math.min(310_000, Math.max(30_000, requested + 5_000));
  return MCP_TOOLS.find((item) => item.name === tool)?.longRunning ? 300_000 : 30_000;
}

// A serial tool may wait this long behind other agents' serial tools before it
// starts; its own deadline (rpcTimeoutFor) only starts when it runs.
export const QUEUE_WAIT_MS = 330_000;
// The bridge outwaits the daemon's queue limit and deadline, so the daemon's
// own answer (with started / completion_unknown) always arrives first.
export function rpcClientTimeoutFor(tool, args = {}) {
  return rpcTimeoutFor(tool, args ?? {}) + (SERIAL_TOOL_NAMES.has(tool) ? QUEUE_WAIT_MS : 0) + 5_000;
}

// Where an agent checks whether a mutation that may have run took effect.
export const COMPLETION_CHECK = Object.freeze({
  start_app_capture: 'get_proxy_status (app_capture)', stop_app_capture: 'get_proxy_status (app_capture)',
  set_proxy_routing: 'get_proxy_status (routing)', clear_proxy_routing: 'get_proxy_status (routing)',
  setup_simulator_certificate: 'get_certificate_status', trust_ca_on_simulators: 'get_certificate_status',
  verify_simulator_certificate: 'get_certificate_status', setup_host_certificate: 'get_certificate_status',
  remove_host_certificate: 'get_certificate_status', rotate_certificate_authority: 'get_certificate_status',
  setup_xcode_preview_certificate: 'get_certificate_status',
  create_map_local: 'list_rules', create_map_remote: 'list_rules', create_blacklist: 'list_rules', create_breakpoint: 'list_rules',
  mock_json_response: 'list_rules', patch_mock_json: 'list_rules', create_network_condition: 'list_rules',
  create_no_cache_rule: 'list_rules', capture_to_mock: 'list_rules', update_rule: 'list_rules', set_rule_enabled: 'list_rules',
  set_rule_priority: 'list_rules', reorder_rules: 'list_rules', remove_rule: 'list_rules', clear_rules: 'list_rules', import_rules: 'list_rules',
  create_capture_session: 'list_capture_sessions', select_capture_session: 'list_capture_sessions',
  import_capture_session: 'list_capture_sessions', purge_capture_session: 'list_capture_sessions', update_capture_session: 'list_capture_sessions',
  create_reverse_proxy: 'list_reverse_proxies', remove_reverse_proxy: 'list_reverse_proxies',
  upsert_transform_plugin: 'list_transform_plugins', remove_transform_plugin: 'list_transform_plugins',
  set_transform_plugin_enabled: 'list_transform_plugins',
  compose_request: 'get_flows', repeat_flow: 'get_flows', edit_and_repeat_flow: 'get_flows',
});

export class ControlServer {
  constructor({
    port = DEFAULT_CONTROL_PORT,
    tools,
    clientRegistry, onHeartbeat = async () => {},
    scopes = ['observe', 'control', ...(readEnvironment('PROXYFAN_ALLOW_SENSITIVE') === '1' ? ['sensitive'] : [])],
    maxConcurrentRequests = DEFAULT_MAX_CONCURRENT_REQUESTS,
    maxLongConcurrentRequests = 16,
    rateLimit = DEFAULT_RATE_LIMIT,
    rateWindowMs = DEFAULT_RATE_WINDOW_MS,
    timeouts = {},
  }) {
    this.port = port;
    this.tools = tools;
    this.clientRegistry = clientRegistry;
    this.onHeartbeat = onHeartbeat;
    this.server = null;
    this.token = null;
    this.queue = Promise.resolve();
    this.rpcTimeoutFor = timeouts.rpcTimeoutFor ?? rpcTimeoutFor;
    this.queueWaitMs = timeouts.queueWaitMs ?? QUEUE_WAIT_MS;
    this.scopes = new Set(scopes);
    this.maxConcurrentRequests = boundedInteger(maxConcurrentRequests, 1, 256, 'maxConcurrentRequests');
    this.rateLimit = boundedInteger(rateLimit, 1, 100_000, 'rateLimit');
    this.rateWindowMs = boundedInteger(rateWindowMs, 1_000, 60 * 60_000, 'rateWindowMs');
    this.maxLongConcurrentRequests = boundedInteger(maxLongConcurrentRequests, 1, 256, 'maxLongConcurrentRequests');
    this.activeLongRequests = 0;
    this.lastRejectionLog = new Map();
    this.activeRequests = 0;
    this.rateBuckets = new Map();
    this.controllers = new Set();
    this.sockets = new Set();
  }

  async start() {
    if (this.server) return this.port;
    this.token = crypto.randomBytes(32).toString('hex');
    await new Promise((resolve, reject) => {
      const srv = http.createServer((req, res) => this.#handle(req, res));
      srv.requestTimeout = 35_000;
      srv.headersTimeout = 10_000;
      srv.keepAliveTimeout = 5_000;
      // Tool deadlines are enforced below; certificate setup and flow waits
      // legitimately outlive the HTTP idle timeout used in earlier versions.
      srv.timeout = 0;
      srv.maxHeadersCount = 100;
      srv.maxRequestsPerSocket = 100;
      srv.maxConnections = 128;
      srv.on('drop', () => this.#reject('control.connections_dropped'));
      srv.on('connection', (socket) => {
        this.sockets.add(socket);
        socket.once('close', () => this.sockets.delete(socket));
      });
      srv.once('error', reject);
      srv.listen(this.port, '127.0.0.1', () => {
        this.server = srv;
        this.port = srv.address().port;
        resolve();
      });
    });
    try { await writeHandshake(this.token, `http://127.0.0.1:${this.port}`, [...this.scopes]); }
    catch (error) { await this.stop(); throw error; }
    return this.port;
  }

  async stop({ queueTimeoutMs = 3000 } = {}) {
    if (!this.server) return;
    const closed = new Promise((resolve) => this.server.close(() => resolve()));
    for (const controller of this.controllers) controller.abort(codedCancellation('Daemon is shutting down.'));
    for (const socket of this.sockets) socket.destroy();
    await closed;
    let timer, queueDrained = false;
    try {
      await Promise.race([this.queue.then(() => { queueDrained = true; }), new Promise((resolve) => {
        timer = setTimeout(resolve, Math.max(0, queueTimeoutMs));
      })]);
    } finally {
      clearTimeout(timer);
      this.server = null;
      await clearHandshake(this.token);
    }
    return { queue_drained: queueDrained };
  }

  #handle(req, res) {
    res.setHeader('cache-control', 'no-store');
    req.on('error', () => res.destroy());
    if (!this.#validAuthority(req.headers.host)) {
      writeControlError(res, 421, 'INVALID_HOST', 'Host header does not identify this local control server.');
      return;
    }
    if (!this.#validOrigin(req.headers.origin)) {
      writeControlError(res, 403, 'INVALID_ORIGIN', 'Origin is not permitted for this local control server.');
      return;
    }
    const auth = req.headers['authorization'] ?? '';
    const expected = `Bearer ${this.token}`;
    if (!constantTimeEqual(auth, expected)) {
      res.writeHead(401, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: false, error: { code: 'UNAUTHORIZED', message: 'unauthorized' } }));
      return;
    }
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      // Headerless pre-rename bridges require the old service marker. New
      // clients identify themselves and accept either generation of daemon.
      res.end(JSON.stringify({ ok: true, service: req.headers['x-proxyfan-client'] === '1' ? 'proxyfan' : req.headers['x-proxy-mate-client'] === '1' ? 'proxy-mate' : 'proxy-mcp', name: 'proxyfan', pid: process.pid, version: SERVER_VERSION }));
      return;
    }
    const clientId = normalizeClientId(req.headers[CLIENT_ID_HEADER] ?? req.headers[PREVIOUS_CLIENT_ID_HEADER]);
    if (!this.#consumeRate(clientId
      ? `client:${clientId}` : `address:${req.socket.remoteAddress}`)) {
      this.#reject('control.rate_limited');
      res.setHeader('retry-after', String(Math.max(1, Math.ceil(this.rateWindowMs / 1000))));
      writeControlError(res, 429, 'RATE_LIMITED', 'Local control request rate limit exceeded.');
      return;
    }
    if (req.method === 'GET' && req.url === '/metrics') {
      if (!this.scopes.has('observe')) {
        writeControlError(res, 403, 'FORBIDDEN_SCOPE', 'Control token lacks observe scope.');
        return;
      }
      let body;
      try { body = JSON.stringify(snapshotMetrics()); } catch { body = null; }
      if (body == null || Buffer.byteLength(body) > 64 * 1024) {
        writeControlError(res, 503, 'METRICS_TOO_LARGE', 'Metrics snapshot exceeds its bounded response size.');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(body);
      return;
    }
    const heartbeat = req.method === 'POST' && req.url === '/heartbeat';
    if (req.method !== 'POST' || (req.url !== '/rpc' && !heartbeat)) {
      res.writeHead(404); res.end(); return;
    }
    const chunks = [];
    let bytes = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      if (tooLarge) return;
      bytes += chunk.length;
      if (bytes > (heartbeat ? 4096 : MAX_RPC_BYTES)) {
        tooLarge = true;
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: `Control body exceeds ${heartbeat ? 4096 : MAX_RPC_BYTES} bytes` } }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', async () => {
      if (tooLarge || res.destroyed) return;
      let payload;
      try { payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
      catch { res.writeHead(400); res.end(JSON.stringify({ ok: false, error: 'bad json' })); return; }
      if (heartbeat) {
        const identity = payload?.client ?? payload;
        const id = identity?.client_id === undefined ? clientId : normalizeClientId(identity.client_id);
        if (!identity || typeof identity !== 'object' || Array.isArray(identity) || !id || id === LEGACY_CLIENT_ID || (clientId && clientId !== id)) {
          writeControlError(res, 400, 'INVALID_CLIENT', 'Heartbeat requires a valid matching client id.');
          return;
        }
        // Headerless envelopes are charged to their client too. Header-bearing
        // bridges already consumed that bucket before body parsing.
        if (!clientId && !this.#consumeRate(`client:${id}`)) {
          writeControlError(res, 429, 'RATE_LIMITED', 'Client heartbeat rate exceeded.'); return;
        }
        try {
          this.clientRegistry?.touch({ ...identity, client_id: id });
          await this.onHeartbeat(id);
          if (res.destroyed) return;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, server_time: Date.now(), interval_ms: this.clientRegistry?.intervalMs ?? 30000 }));
        } catch {
          if (!res.destroyed) writeControlError(res, 503, 'HEARTBEAT_FAILED', 'Heartbeat renewal failed.');
        }
        return;
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)
        || typeof payload.tool !== 'string'
        || (payload.args != null && (typeof payload.args !== 'object' || Array.isArray(payload.args)))) {
        writeControlError(res, 400, 'INVALID_RPC', 'Expected an object containing a tool name and object args.');
        return;
      }
      const { tool } = payload;
      let args = payload.args ?? {};
      const versions = { daemon_version: SERVER_VERSION,
        bridge_version: typeof payload.client?.bridge_version === 'string' ? payload.client.bridge_version.slice(0, 32) : null };
      const fn = Object.hasOwn(this.tools, tool) ? this.tools[tool] : null;
      if (typeof fn !== 'function') {
        writeControlError(res, 404, 'UNKNOWN_TOOL', `unknown tool: ${String(tool).slice(0, 128)}`, { details: versions,
          recovery: ['The daemon is older or newer than this bridge. Run npx --yes proxyfan@latest status; restart the daemon or the MCP client so both run the same version.'] });
        return;
      }
      const definition = MCP_TOOLS.find((item) => item.name === tool);
      let ignoredWarning = null;
      if (definition) {
        // z.object strips unknown keys silently; a newer bridge's safety flag
        // must never be dropped from a mutation without telling the caller.
        const unknown = Object.keys(args).filter((key) => !Object.hasOwn(definition.inputSchema, key)).slice(0, 16);
        if (unknown.length && !READ_ONLY_TOOL_NAMES.has(tool)) {
          writeControlError(res, 400, 'INVALID_ARGUMENTS', `This daemon does not know argument(s) ${unknown.join(', ')} for ${tool}.`, {
            details: { unknown_arguments: unknown, issues: [], ...versions },
            recovery: ['Bridge and daemon may run different versions. Run npx --yes proxyfan@latest status; restart the daemon or the MCP client so both run the same version, or retry without these arguments.'] });
          return;
        }
        if (unknown.length) ignoredWarning = `This daemon (${SERVER_VERSION}) ignored unknown argument(s) ${unknown.join(', ')}; bridge and daemon may run different versions.`;
        const parsed = z.object(definition.inputSchema).safeParse(args);
        if (!parsed.success) {
          writeControlError(res, 400, 'INVALID_ARGUMENTS', 'Arguments do not satisfy the MCP tool schema.', {
            details: { issues: parsed.error.issues.slice(0, 8).map((issue) => ({ path: issue.path.join('.'), message: issue.message })), ...versions },
            recovery: ['Fix the listed arguments and retry. If they look correct, bridge and daemon may run different versions: run npx --yes proxyfan@latest status.'] });
          return;
        }
        args = parsed.data;
      }
      const requiredScope = READ_ONLY_TOOL_NAMES.has(tool) || !MCP_TOOLS.some((definition) => definition.name === tool)
        ? 'observe'
        : 'control';
      if (!this.scopes.has(requiredScope) || (args?.include_sensitive === true && !this.scopes.has('sensitive'))) {
        res.writeHead(403, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end(JSON.stringify({
          ok: false,
          error: {
            code: 'FORBIDDEN_SCOPE',
            message: `Control token lacks required ${args?.include_sensitive === true ? 'sensitive' : requiredScope} scope.`,
            details: { required_scope: args?.include_sensitive === true ? 'sensitive' : requiredScope },
            recovery: args?.include_sensitive === true
              ? ['Retry include_sensitive=false for redacted text. Do not restart shared capture merely to export JSON.']
              : ['Use a control-authorized connection for this mutation.'],
          },
        }));
        return;
      }
      const longRunning = tool === 'wait_for_flow' || /request|repeat|curl/.test(tool) || definition?.longRunning;
      const pool = longRunning ? 'activeLongRequests' : 'activeRequests';
      const limit = longRunning ? this.maxLongConcurrentRequests : this.maxConcurrentRequests;
      if (this[pool] >= limit) {
        this.#reject(longRunning ? 'control.long_busy' : 'control.busy');
        writeControlError(res, 503, longRunning ? 'CONTROL_LONG_BUSY' : 'CONTROL_BUSY', 'Local control server concurrency limit reached.');
        return;
      }
      this[pool] += 1;
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        this[pool] -= 1;
      };
      res.once('finish', release);
      res.once('close', release);
      const controller = new AbortController();
      this.controllers.add(controller);
      const serial = SERIAL_TOOL_NAMES.has(tool);
      // Waiting behind another agent's serial tool is limited separately; the
      // tool's own deadline starts only when it starts running.
      let started = false, settled = false, deadline;
      const queueDeadline = serial ? setTimeout(() => controller.abort(queueTimeoutError(this.queueWaitMs)), this.queueWaitMs) : null;
      try {
        // Serialize only shared-state mutations. Reads, waits, request replay,
        // and breakpoint resolution must remain concurrent: a composed request
        // may itself be paused and need a second MCP call to resolve it.
        res.once('close', () => {
          if (!res.writableEnded) controller.abort(codedCancellation('RPC client disconnected.'));
        });
        const invoke = () => {
          clearTimeout(queueDeadline);
          if (controller.signal.aborted) throw controller.signal.reason ?? codedCancellation();
          started = true;
          deadline = setTimeout(() => controller.abort(Object.assign(new Error('Tool deadline exceeded.'), { code: 'DAEMON_TIMEOUT' })), this.rpcTimeoutFor(tool, args ?? {}));
          this.clientRegistry?.touch({ ...payload.client, client_id: normalizeClientId(payload.client?.client_id) ?? clientId });
          return fn(args ?? {}, { signal: controller.signal,
            client_id: normalizeClientId(payload.client?.client_id) ?? LEGACY_CLIENT_ID,
            task_id: normalizeTaskId(payload.client?.task_id),
            bridge_version: typeof payload.client?.bridge_version === 'string' ? payload.client.bridge_version.slice(0, 32) : null });
        };
        const operation = serial
          ? this.queue.then(invoke)
          : Promise.resolve().then(invoke);
        if (serial) this.queue = operation.catch(() => {});
        operation.then(() => { settled = true; }, () => { settled = true; });
        let result = await Promise.race([
          operation,
          new Promise((_, reject) => controller.signal.addEventListener('abort', () => reject(controller.signal.reason), { once: true })),
        ]);
        // Serialize before committing headers. A stringify failure after
        // writeHead lands in the catch below, which would writeHead a second
        // time; that throws ERR_HTTP_HEADERS_SENT inside this async 'end'
        // handler, where nothing can catch it, and takes the daemon down.
        this.clientRegistry?.touch({ ...payload.client, client_id: normalizeClientId(payload.client?.client_id) ?? clientId });
        if (ignoredWarning) result = withWarning(result, ignoredWarning);
        const body = JSON.stringify({ ok: true, result, daemon_version: SERVER_VERSION });
        if (res.destroyed) return;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(body);
      } catch (e) {
        if (res.headersSent || res.writableEnded || res.destroyed) { res.destroy(); return; }
        let body;
        try { body = JSON.stringify({ ok: false, error: serializeToolError(completionError(e, tool, started, !settled), tool), daemon_version: SERVER_VERSION }); }
        catch { body = JSON.stringify({ ok: false, error: { code: 'TOOL_FAILED', message: 'Tool failed with non-serializable error details.' }, daemon_version: SERVER_VERSION }); }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(body);
      } finally {
        clearTimeout(queueDeadline);
        clearTimeout(deadline);
        this.controllers.delete(controller);
      }
    });
  }

  #validAuthority(host) {
    if (typeof host !== 'string' || host.length > 255) return false;
    const normalized = host.trim().toLowerCase();
    return normalized === `127.0.0.1:${this.port}`
      || normalized === `localhost:${this.port}`
      || normalized === `[::1]:${this.port}`;
  }

  #validOrigin(origin) {
    if (origin === undefined) return true; // CLI/stdio daemon calls have no Origin.
    if (typeof origin !== 'string' || origin.length > 512) return false;
    try {
      const parsed = new URL(origin);
      return parsed.protocol === 'http:'
        && parsed.username === ''
        && parsed.password === ''
        && parsed.pathname === '/'
        && parsed.search === ''
        && parsed.hash === ''
        && ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname.toLowerCase())
        && Number(parsed.port || 80) === this.port;
    } catch { return false; }
  }

  #reject(counter) {
    increment(counter);
    const now = Date.now();
    if (!this.lastRejectionLog.has(counter) || now - this.lastRejectionLog.get(counter) >= 10_000) {
      this.lastRejectionLog.set(counter, now);
      logLine('control', 'request rejected', { reason: counter });
    }
  }

  #consumeRate(remoteAddress) {
    const key = String(remoteAddress ?? 'local');
    const now = Date.now();
    for (const [bucketKey, bucket] of this.rateBuckets) {
      if (now - bucket.startedAt >= this.rateWindowMs) this.rateBuckets.delete(bucketKey);
    }
    const current = this.rateBuckets.get(key);
    if (!current || now - current.startedAt >= this.rateWindowMs) {
      this.rateBuckets.set(key, { startedAt: now, count: 1 });
      return true;
    }
    current.count += 1;
    return current.count <= this.rateLimit;
  }
}

function writeControlError(res, status, code, message, extra = {}) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify({ ok: false, error: { code, message, retryable: status === 429 || status === 503,
    recovery: status === 429 || status === 503 ? ['Wait for control capacity before submitting another call.'] : [], ...extra },
  daemon_version: SERVER_VERSION }));
}

function boundedInteger(value, minimum, maximum, name) {
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new TypeError(`${name} must be an integer from ${minimum} to ${maximum}`);
  }
  return value;
}

function constantTimeEqual(a, b) {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

// Client side: connect to a running daemon, forward an RPC call.
export async function callDaemon({ controlUrl, token, tool, args, timeoutMs = rpcClientTimeoutFor(tool, args), signal, client } = {}) {
  const url = new URL('/rpc', controlUrl);
  const body = JSON.stringify({ tool, args: args ?? {}, client: { bridge_version: SERVER_VERSION, client_id: normalizeClientId(client?.client_id), task_id: normalizeTaskId(client?.task_id) } });
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(codedCancellation('Daemon RPC was cancelled before it started.'));
    let settled = false;
    let deadline;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      signal?.removeEventListener('abort', onAbort);
      callback(value);
    };
    const onAbort = () => {
      // The request was already submitted: a mutation may have started.
      const error = READ_ONLY_TOOL_NAMES.has(tool) ? codedCancellation('Daemon RPC was cancelled.')
        : Object.assign(codedCancellation('Daemon RPC was cancelled; the operation may have started.'), {
          retryable: false, details: { completion_unknown: true }, recovery: completionRecovery(tool) });
      req.destroy(error);
      finish(reject, error);
    };
    const req = http.request({
      method: 'POST',
      host: url.hostname,
      port: url.port || 80,
      path: url.pathname,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        'authorization': `Bearer ${token}`,
        ...clientIdentityHeaders(client?.client_id),
      },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      let bytes = 0;
      res.on('data', (c) => {
        bytes += c.length;
        if (bytes > 32 * 1024 * 1024) req.destroy(Object.assign(new Error('Daemon response exceeds 32 MiB; request a smaller page.'), { code: 'RESPONSE_TOO_LARGE' }));
        else chunks.push(c);
      });
      res.on('error', (error) => finish(reject, transportFailure(error, tool)));
      res.on('aborted', () => finish(reject, transportFailure(Object.assign(new Error('Daemon response was interrupted.'), { code: 'ECONNRESET' }), tool)));
      res.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
        catch { return finish(reject, new Error(`daemon returned non-JSON (status ${res.statusCode})`)); }
        if (!parsed || typeof parsed !== 'object' || typeof parsed.ok !== 'boolean') {
          return finish(reject, Object.assign(new Error('Daemon returned an invalid RPC envelope.'), { code: 'INVALID_DAEMON_RESPONSE' }));
        }
        if (!parsed.ok) {
          const detail = typeof parsed.error === 'object' ? parsed.error : { message: parsed.error };
          const error = new Error(detail?.message ?? 'daemon error');
          error.code = detail?.code ?? 'DAEMON_ERROR';
          if (detail?.retryable !== undefined) error.retryable = detail.retryable;
          if (detail?.recovery !== undefined) error.recovery = detail.recovery;
          if (detail?.details !== undefined) error.details = detail.details;
          return finish(reject, error);
        }
        finish(resolve, withSkewWarning(parsed.result, parsed.daemon_version));
      });
    });
    signal?.addEventListener('abort', onAbort, { once: true });
    deadline = setTimeout(() => req.destroy(Object.assign(new Error('daemon rpc deadline exceeded'), { code: 'DAEMON_TIMEOUT' })), timeoutMs + 1000);
    req.on('error', (error) => finish(reject, transportFailure(error, tool)));
    req.on('timeout', () => {
      const error = new Error('daemon rpc timeout');
      error.code = 'DAEMON_TIMEOUT';
      req.destroy(error);
    });
    req.write(body);
    req.end();
  });
}

function transportFailure(error, tool) {
  if (!['ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'DAEMON_TIMEOUT'].includes(error?.code)) return error;
  const readOnly = READ_ONLY_TOOL_NAMES.has(tool);
  return Object.assign(new Error(readOnly
    ? 'The daemon connection failed. Retry this read after recovery.'
    : 'The daemon connection failed; the operation may have completed. Inspect shared state before resubmitting.'), {
    code: error.code === 'DAEMON_TIMEOUT' ? 'DAEMON_TIMEOUT' : 'DAEMON_DISCONNECTED',
    retryable: readOnly,
    details: { transport_code: error.code, completion_unknown: !readOnly },
    recovery: readOnly ? ['Retry after the daemon is healthy.'] : completionRecovery(tool),
  });
}

function completionRecovery(tool) {
  const check = COMPLETION_CHECK[tool] ?? 'get_proxy_status';
  return [`Call ${check} to see whether ${tool} took effect before resubmitting it; never replay it blindly.`,
    'get_proxy_status lists recent_operations, which shows when a long tool finishes after its caller stopped waiting.'];
}

// One contract for a deadline or cancellation: a tool that never started is
// safe to retry; a mutation that started may still complete in the daemon.
function completionError(error, tool, started, stillRunning) {
  if (!['DAEMON_TIMEOUT', 'REQUEST_CANCELLED'].includes(error?.code)) return error;
  if (!started) {
    return Object.assign(new Error(`${error.message} Not started; safe to retry.`), { code: error.code, retryable: true,
      details: { completion_unknown: false, started: false } });
  }
  if (READ_ONLY_TOOL_NAMES.has(tool)) return Object.assign(new Error(error.message), { code: error.code, retryable: true });
  return Object.assign(new Error(`${error.message} ${tool} had started and may still complete.`), { code: error.code, retryable: false,
    details: { completion_unknown: true, started: true, still_running: stillRunning }, recovery: completionRecovery(tool) });
}

function queueTimeoutError(waitMs) {
  return Object.assign(new Error(`Not started; safe to retry. The call waited ${Math.round(waitMs / 1000)} s behind other agents' serial tools.`), {
    code: 'CONTROL_QUEUE_TIMEOUT', retryable: true, details: { completion_unknown: false, started: false },
    recovery: ['Another long tool (often Simulator or certificate setup) held the shared queue. Retry after it finishes.'] });
}

function withWarning(result, warning) {
  if (!result || typeof result !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(result))) return result;
  if (result.warnings !== undefined && !Array.isArray(result.warnings)) return result;
  return { ...result, warnings: [...(result.warnings ?? []), warning] };
}

// Bridge side: say once per version pair that bridge and daemon differ, so
// UNKNOWN_TOOL or argument errors during an upgrade have a visible cause.
const warnedVersionPairs = new Set();
function withSkewWarning(result, daemonVersion) {
  if (typeof daemonVersion !== 'string' || daemonVersion === SERVER_VERSION) return result;
  const pair = `${SERVER_VERSION}\u0000${daemonVersion}`;
  if (warnedVersionPairs.has(pair)) return result;
  const warned = withWarning(result, `This ProxyFan bridge runs ${SERVER_VERSION} but the daemon runs ${daemonVersion.slice(0, 32)}. Run npx --yes proxyfan@latest status; restart the daemon or the MCP client so both run the same version.`);
  if (warned !== result) warnedVersionPairs.add(pair);
  return warned;
}

function serializeToolError(error, tool) {
  const recovery = error?.recovery ?? (error?.code === 'PATH_NOT_AUTHORIZED'
    && ['save_body_to_file', 'export_har', 'export_capture_session'].includes(tool)
    ? ['Retry without path and read the returned private export file. Arbitrary scratch paths are not authorized.'] : undefined);
  return {
    code: error?.code ?? 'TOOL_FAILED',
    message: error?.message ?? String(error),
    ...(error?.retryable !== undefined ? { retryable: error.retryable === true } : {}),
    ...(recovery !== undefined ? { recovery } : {}),
    ...(error?.details !== undefined ? { details: error.details } : {}),
  };
}

function codedCancellation(message = 'Request cancelled.') {
  const error = new Error(message);
  error.code = 'REQUEST_CANCELLED';
  error.retryable = true;
  return error;
}

// Probe the daemon: GET /health. Returns true if alive.
export async function probeDaemon(controlUrl, token, timeoutMs = 1500, client) {
  if (!token) return false;
  let url;
  try {
    url = new URL('/health', controlUrl);
    if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) return false;
  } catch { return false; }
  return new Promise((resolve) => {
    let timer;
    const finish = (value) => { clearTimeout(timer); resolve(value); };
    const req = http.get({
      host: url.hostname,
      port: url.port || 80,
      path: url.pathname,
      headers: { authorization: `Bearer ${token}`, 'x-proxyfan-client': '1',
        ...clientIdentityHeaders(client?.client_id) },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      let bytes = 0;
      res.on('data', (c) => { bytes += c.length; if (bytes > 4096) { req.destroy(); finish(false); } else chunks.push(c); });
      res.on('error', () => finish(false));
      res.on('aborted', () => finish(false));
      res.on('end', () => {
        try {
          const p = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          finish(res.statusCode === 200 && p?.ok === true && ['proxyfan', 'proxy-mate', 'proxy-mcp'].includes(p.service));
        } catch { finish(false); }
      });
    });
    timer = setTimeout(() => { req.destroy(); finish(false); }, timeoutMs);
    req.on('error', () => finish(false));
    req.on('timeout', () => { req.destroy(); finish(false); });
  });
}
