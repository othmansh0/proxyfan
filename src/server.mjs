#!/usr/bin/env node
import { readEnvironment } from './lib/environment.mjs';
// proxyfan — local HTTP(S) capture, routing, mocking, and Simulator setup.
//
// Two run shapes share the same internals:
//   * stdio MCP server (default)  — forwards to the shared daemon. It never
//                                    starts a competing capture engine.
//   * `--daemon`                   — long-lived. Owns the proxy, PAC server,
//                                    state, rules, simulator watcher, and a
//                                    control HTTP server (default :8082) so
//                                    multiple MCP clients can share state.
//
// Plus CLI subcommands: `doctor`, `install`, `uninstall`, `status`.

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { promises as fs } from 'node:fs';
import url from 'node:url';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { runCaptureSetup } from './lib/setup.mjs';
import { initializePackage } from './lib/onboarding.mjs';
import { acquireRuntime, reconcileRuntime, installShutdownHandlers } from './lib/runtime.mjs';
import { startLogMaintenance } from './lib/log-maintenance.mjs';
import { waitForReadyDaemon } from './lib/daemon-connection.mjs';
import { startResourceSubscriptionMonitor } from './lib/resource-monitor.mjs';
import { SERVER_INSTRUCTIONS } from './lib/guidance.mjs';
import { recordRuntimeEvent, recordPreviousExit } from './lib/runtime-identity.mjs';
import { logLine, errorFields } from './lib/log-line.mjs';
import { rememberCaptureLease, INTERNAL_CAPTURE_CONTROL } from './lib/capture-lease.mjs';
import { configureConnectionAttempts, connectionAttemptTimeout } from './lib/network-policy.mjs';

import { ProxyEngine, CA_CERT } from './lib/proxy.mjs';
import { PacServer, recordRoutingSuspension, rearmRouting } from './lib/pac.mjs';
import { createDaemonPacServer } from './lib/pac-host.mjs';
import { createClientRegistry } from './lib/client-registry.mjs';
import { makeTools, INTERNAL_PRESENCE_LOST, INTERNAL_ROUTING_CONTROL } from './lib/tools.mjs';
import {
  readState, isStateStale, defensiveNetworkResetAllServices, sweepStaleTempFiles, readProcessIdentity,
  writePidFile, readPidFile, clearPidFile, clearState, patchState, readHandshake,
} from './lib/state.mjs';
import { startLiveness } from './lib/liveness.mjs';
import { startEventLoopMetrics } from './lib/event-loop-metrics.mjs';
import { ControlServer, callDaemon, probeDaemon, DEFAULT_CONTROL_PORT, SERIAL_TOOL_NAMES } from './lib/control.mjs';
import { doctorSweep, PROXY_PORT_DEFAULT, PAC_PORT_DEFAULT } from './lib/doctor.mjs';
import { validateCustomCaPaths } from './lib/ca-paths.mjs';
import { installLaunchAgent, launchAgentStatus } from './lib/launchagent.mjs';
import { installPreflight } from './lib/install-preflight.mjs';
import { runUninstall as uninstallService } from './lib/uninstall.mjs';
import { installHealth } from './lib/install-health.mjs';
import { applyPacRouting, clearPacRouting, validateRoutingDomains } from './lib/pac.mjs';
import { trustCaOnSimulators } from './lib/sim.mjs';
import { setupSimulatorRouting } from './lib/simulator-routing.mjs';
import { ensureCA } from './lib/proxy.mjs';
import { STATE_DIR, SERVER_VERSION } from './lib/config.mjs';
import { MCP_SERVER_INFO } from './lib/branding.mjs';
import { setupHostCertificate, removeHostCertificate } from './lib/host-cert.mjs';
import { loadRules } from './lib/rules.mjs';
import {
  MCP_RESOURCE_URIS, registerMcpPrompts, registerMcpResources,
  registerMcpResourceSubscriptions, registerMcpTools,
} from './lib/mcp-contract.mjs';

const STATUS_MUTATION_TOOLS = new Set([
  'start_app_capture', 'stop_app_capture',
  'start_proxy', 'stop_proxy', 'set_proxy_routing', 'clear_proxy_routing',
  'toggle_recording', 'clear_session', 'select_capture_session',
  'create_capture_session', 'update_capture_session', 'purge_capture_session',
  'start_sim_watcher', 'stop_sim_watcher', 'enable_ssl_proxying',
  'upsert_transform_plugin', 'remove_transform_plugin',
  'set_transform_plugin_enabled', 'create_transform_plugin_rule',
  'start_operator_ui', 'stop_operator_ui',
]);

// ---- run modes ----
async function runStdio({ requireDaemon = false } = {}) {
  const { createDaemonReadiness } = await import('./lib/daemon-connection.mjs');
  const { newClientId, normalizeTaskId } = await import('./lib/client-identity.mjs');
  const client = { client_id: newClientId(), task_id: null };
  const readiness = createDaemonReadiness({ client });
  let localReady = null, localTools = null, releaseRuntime = null;
  let daemonSeen = false, closing = false;
  let stopResourceMonitor = () => {};
  let localQueue = Promise.resolve();
  installShutdownHandlers(async () => {
    closing = true;
    stopResourceMonitor();
    await localReady?.catch(() => {});
    await localQueue;
    if (localTools) {
      await localTools.stop_operator_ui();
      await localTools[INTERNAL_CAPTURE_CONTROL].stop_proxy();
    }
    if (releaseRuntime) await releaseRuntime();
  }, { stdin: true });
  const dispatch = async (tool, args, context = {}) => {
    // Task id per call, as in the thin bridge: an explicit task_id labels only
    // this call; the default task is set by a lease and cleared when it ends.
    const caller = { ...client, task_id: normalizeTaskId(args?.task_id) ?? client.task_id };
    if (closing) throw new Error('proxyfan is shutting down.');
    // Resolve the handshake for EVERY call: launchd restarts rotate the token
    // and can change the port. Never retry a mutation after an ambiguous error.
    if (!localReady) {
      const state = await readState();
      const daemonExpected = requireDaemon || daemonSeen || (state?.pid && !await isStateStale());
      const handshake = await readiness.waitForReady({
        timeoutMs: daemonExpected ? 15_000 : 0, signal: context.signal,
      });
      if (handshake) {
        daemonSeen = true;
        const result = await callDaemon({ ...handshake, client: caller, tool, args, signal: context.signal });
        readiness.recordSuccess(handshake);
        if (tool === 'acquire_capture_lease') client.task_id = normalizeTaskId(result?.task_id) ?? caller.task_id;
        if (['finish_capture_task', 'release_capture_lease'].includes(tool) && client.task_id === caller.task_id) client.task_id = null;
        return result;
      }
      if (daemonExpected) {
        throw Object.assign(new Error('The shared daemon is unavailable after a bounded readiness wait. This MCP connection remains open.'), {
          code: 'DAEMON_UNAVAILABLE', retryable: true,
          recovery: ['Run npx --yes proxyfan@latest status and inspect the daemon stderr log.',
            'If not installed, run npx --yes proxyfan@latest init (or npx --yes proxyfan@latest install with the capture options for your workflow).',
            'Retry the tool call after daemon recovery; do not restart the MCP client.'],
        });
      }
      // Claim state lazily: initializing/listing MCP tools must never change
      // network settings or create a competing proxy.
      if (!localReady) localReady = (async () => {
        configureConnectionAttempts();
        releaseRuntime = await acquireRuntime();
        await reconcileRuntime();
        localTools = makeTools({ engine: new ProxyEngine(), pacServer: new PacServer(), mode: 'in-process' });
      })();
    }
    try { await localReady; }
    catch (error) {
      localReady = null;
      if (releaseRuntime) { await releaseRuntime(); releaseRuntime = null; }
      throw error;
    }
    const invoke = () => {
      if (closing || context.signal?.aborted) throw Object.assign(new Error('Request cancelled.'), { code: 'REQUEST_CANCELLED' });
      if (!Object.hasOwn(localTools, tool)) throw new Error(`unknown tool: ${tool}`);
      return localTools[tool](args ?? {}, context);
    };
    const operation = SERIAL_TOOL_NAMES.has(tool) ? localQueue.then(invoke) : Promise.resolve().then(invoke);
    if (SERIAL_TOOL_NAMES.has(tool)) localQueue = operation.catch(() => {});
    return operation;
  };

  const mcp = new McpServer(
    MCP_SERVER_INFO,
    { capabilities: { tools: {}, logging: {} }, instructions: SERVER_INSTRUCTIONS },
  );
  const resourceSubscriptions = registerMcpResourceSubscriptions(mcp);
  const observableDispatch = async (tool, args, context) => {
    const value = await dispatch(tool, args, context);
    if (STATUS_MUTATION_TOOLS.has(tool)) void resourceSubscriptions.notifyStatus().catch(() => {});
    const flowId = value?.flow?.id ?? value?.flow_id ?? value?.id;
    if (flowId && /flow|request|curl/.test(tool)) void resourceSubscriptions.notifyLiveFlow(flowId).catch(() => {});
    return value;
  };
  registerMcpTools(mcp, rememberCaptureLease(observableDispatch), { legacyAliases: readEnvironment('PROXYFAN_LEGACY_OUTPUT') === '1' });
  registerMcpResources(mcp, observableDispatch);
  registerMcpPrompts(mcp);
  const transport = new StdioServerTransport();
  await mcp.connect(transport);
  stopResourceMonitor = startResourceSubscriptionMonitor(dispatch, resourceSubscriptions);
}

async function runDaemon(args) {
  configureConnectionAttempts();
  let releaseRuntime = async () => {}, stopLogMaintenance = () => {};
  let engine, tools, startupResourcesReady = false;
  let presenceTimer;
  const clientRegistry = createClientRegistry({ sweepIntervalMs: 15000, onPresenceLost: client => tools[INTERNAL_PRESENCE_LOST](client) });
  // Liveness answers from a worker thread so the guardian can tell a slow main
  // loop from a hung process; loop metrics feed /metrics and the liveness body.
  let liveness = null, loopMetrics = null;
  const stopObservability = async () => {
    loopMetrics?.stop(); loopMetrics = null;
    try { await liveness?.stop(); } catch { /* best effort */ }
    liveness = null;
  };
  const durations = Object.fromEntries(['lock', 'reconcile', 'session_restore', 'ca', 'host_trust', 'engine', 'routing', 'trust', 'rules', 'watcher', 'control'].map(name => [`${name}_ms`, 0]));
  let phase = 'lock', phaseAt = performance.now();
  const phaseStart = (next) => {
    durations[`${phase}_ms`] += Math.round(performance.now() - phaseAt);
    phase = next; phaseAt = performance.now();
  };
  let ctrl = null;
  let finishStartup;
  const startupSettled = new Promise((resolve) => { finishStartup = resolve; });
  const cleanup = async (deadline = performance.now() + 19000) => {
    // Leave one second for installShutdownHandlers' final event-journal flush.
    const remaining = () => Math.max(0, deadline - performance.now());
    const step = async (name, budgetMs, run) => {
      const started = performance.now();
      let timer, ok = false;
      try {
        const result = await Promise.race([
          Promise.resolve().then(run),
          new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${name} shutdown budget exhausted`)), Math.max(0, Math.min(budgetMs, remaining()))); }),
        ]);
        ok = true;
        return result;
      } catch (error) {
        logLine('daemon', 'shutdown step failed', { step: name, ...errorFields(error) });
      } finally {
        clearTimeout(timer);
        logLine('daemon', 'shutdown step', { step: name, elapsed_ms: Math.round(performance.now() - started), ok });
      }
    };
    stopLogMaintenance();
    await startupSettled;
    clearInterval(presenceTimer);
    const routingDeadline = performance.now() + Math.min(6000, remaining());
    let routingRestored = false;
    await step('routing', 6000, async () => {
      // Stop claim-expiry timers first so no sync re-applies routing mid-shutdown;
      // claims stay on disk for re-arm after restart.
      try { await tools[INTERNAL_ROUTING_CONTROL]?.stop?.(); } catch { /* best effort */ }
      const routingState = await readState();
      await recordRoutingSuspension({ state: routingState, reason: 'daemon_shutdown', phase: 'pending' });
      await tools[INTERNAL_CAPTURE_CONTROL].stop_proxy({}, {
        routingOnly: true, timeoutCapMs: () => Math.max(0, routingDeadline - performance.now()),
      });
      routingRestored = true;
      try { await recordRoutingSuspension({ state: routingState, reason: 'daemon_shutdown' }); }
      catch (error) { logLine('daemon', 'routing suspension record failed', errorFields(error)); }
    });
    await step('control', 3000, async () => {
      const result = await ctrl?.stop({ queueTimeoutMs: Math.min(3000, remaining()) });
      if (result?.queue_drained === false) throw new Error('Control queue shutdown budget exhausted');
    });
    // A queued call (start_app_capture) may have applied a PAC after the first
    // restore: restore again once the control queue has drained.
    await step('routing_recheck', 3000, async () => {
      if (!(await readState())?.routing_active) return;
      routingRestored = false;
      const recheckDeadline = performance.now() + Math.min(3000, remaining());
      await tools[INTERNAL_CAPTURE_CONTROL].stop_proxy({}, {
        routingOnly: true, timeoutCapMs: () => Math.max(0, recheckDeadline - performance.now()),
      });
      routingRestored = true;
    });
    await step('operator_ui', 1000, () => tools.stop_operator_ui());
    const configuredDrain = Number(readEnvironment('PROXYFAN_DRAIN_MS') ?? 8000);
    const graceMs = Math.max(0, Math.min(Number.isFinite(configuredDrain) && configuredDrain >= 0 ? configuredDrain : 8000, remaining() - 3000));
    await step('capture', Math.max(0, remaining() - 2000), () => tools[INTERNAL_CAPTURE_CONTROL].stop_proxy({}, { skipRouting: true, graceMs }));
    await step('pid', 250, () => clearPidFile());
    await step('state', 500, async () => {
      if (!routingRestored) return; // Keep routing breadcrumbs for recovery.
      const state = await readState();
      if (state?.routing_active) return; // Routing was re-applied; keep its recovery record.
      const lease = state?.capture_lease;
      await clearState();
      await patchState({ active_session_id: engine.sessionId,
        routing_suspended: state?.routing_suspended,
        ...(lease && Date.parse(lease.expires_at) > Date.now() ? { capture_lease: lease } : {}) });
    });
    await step('observability', 500, () => stopObservability());
    await step('lock', remaining(), () => releaseRuntime());
  };
  const shutdown = installShutdownHandlers(async () => {
    const deadline = performance.now() + 19000;
    await startupSettled;
    if (startupResourcesReady) return cleanup(deadline);
    stopLogMaintenance();
    await stopObservability();
    await releaseRuntime();
  });
  try {
  releaseRuntime = await acquireRuntime({ shutdown });
  phaseStart('reconcile');
  await sweepStaleTempFiles(STATE_DIR);
  await reconcileRuntime();
  loopMetrics = startEventLoopMetrics();
  try { liveness = await startLiveness(); }
  catch (error) { logLine('daemon', 'liveness unavailable', errorFields(error)); }
  stopLogMaintenance = startLogMaintenance();
  phaseStart('session_restore');
  engine = new ProxyEngine();
  const priorState = await readState();
  if (priorState?.active_session_id) {
    try { await engine.setActiveSession(priorState.active_session_id, { create: false }); }
    catch (error) { engine.diagnostics.push({ kind: 'session-restore-failed', code: error.code ?? 'SESSION_RESTORE_FAILED' }); }
  }
  const pacServer = createDaemonPacServer();
  const { domains, tls_passthrough } = await loadDomainsConfig(args);
  // One set of engine options for the daemon's own start and for every later
  // restart (for example by start_app_capture after stop_proxy).
  const engineDefaults = Object.freeze({
    tlsPassthrough: tls_passthrough, allowRemote: args.allowRemoteProxy, allowedRemoteIps: args.remoteAllowlist,
    remoteAccessTtlSeconds: args.remoteAccessTtlSeconds, captureBodyMode: args.captureBodyMode,
    enableSocks: args.enableSocks, caKeyPath: args.caKeyPath, caCertPath: args.caCertPath,
  });
  tools = makeTools({ engine, pacServer, mode: 'daemon', clientRegistry, pacPort: args.pacPort ?? PAC_PORT_DEFAULT, networkService: args.networkService, engineDefaults });

  if (!args.skipRouting && domains.length) validateRoutingDomains(domains, { allowBroad: args.allowBroadRouting === true });

  const proxyPort = args.proxyPort ?? PROXY_PORT_DEFAULT;
  const pacPort   = args.pacPort   ?? PAC_PORT_DEFAULT;
  const controlPort = args.controlPort ?? DEFAULT_CONTROL_PORT;

  if (!args.skipRouting && args.skipHostTrust && domains.includes('*')) {
    throw new Error('--no-host-trust cannot be combined with broad default routing; supply narrow --domains or use --no-routing');
  }

  startupResourcesReady = true;
  phaseStart('ca');
  if ((args.caKeyPath == null) !== (args.caCertPath == null)) {
    throw new Error('--ca-key and --ca-cert must be provided together');
  }
  if (!args.caCertPath) await ensureCA();
  phaseStart('host_trust');
  const activeCaCert = args.caCertPath ?? CA_CERT;
  if (!args.skipHostTrust) {
    const hostTrust = await setupHostCertificate(activeCaCert);
    if (!hostTrust.ok || !hostTrust.trusted) {
      const error = new Error(hostTrust.recovery ?? hostTrust.error ?? 'host CA trust could not be verified');
      error.code = hostTrust.code ?? 'HOST_CA_NOT_TRUSTED';
      throw error;
    }
  }
  phaseStart('engine');
  await engine.start({ port: proxyPort, ...engineDefaults });
  process.stderr.write(`[proxyfan] proxy listening on :${engine.port}\n`);

  phaseStart('routing');
  let routing = null;
  let trust = null;
  if (!args.skipRouting && domains.length > 0) {
    const applyRouting = async () => {
      phaseStart('routing');
      const result = await applyPacRouting({
      domains,
      networkService: args.networkService,
      pacPort,
      proxyPort: engine.port,
      pacServer,
      allowBroad: args.allowBroadRouting === true,
      });
      phaseStart('trust');
      return result;
    };
    if (args.skipTrust) routing = await applyRouting();
    else {
      phaseStart('trust');
      ({ trust, routing } = await setupSimulatorRouting({
        certPath: activeCaCert, keyPath: engine.caKeyPath, applyRouting,
      }));
    }
    process.stderr.write(`[proxyfan] routing on for ${routing.networkService} via ${routing.pacUrl}\n`);
  }

  phaseStart('trust');
  if (!args.skipTrust) {
    trust ??= await trustCaOnSimulators(activeCaCert);
    if (trust.trusted?.length) {
      process.stderr.write(`[proxyfan] CA imported on ${trust.trusted.length} simulator(s): ${trust.trusted.map((s) => s.name).join(', ')}\n`);
    }
  }

  phaseStart('rules');
  // Replay any previously persisted rules.
  try {
    const persisted = await loadRules();
    let replayed = 0;
    const failures = [];
    for (const r of persisted) {
      try { await engine.registerRule(r); replayed += 1; }
      catch (error) {
        failures.push({ rule_id: r.rule_id ?? r.id ?? null, error: error?.message ?? String(error) });
      }
    }
    if (replayed) process.stderr.write(`[proxyfan] replayed ${replayed} persisted rule(s)\n`);
    if (failures.length) {
      engine.diagnostics.push({ kind: 'rule-replay-failures', timestamp: Date.now(), failures });
      process.stderr.write(`[proxyfan] failed to replay ${failures.length} persisted rule(s); inspect get_diagnostics\n`);
    }
  } catch (error) {
    engine.diagnostics.push({ kind: 'rule-load-error', timestamp: Date.now(), error: error?.message ?? String(error) });
    process.stderr.write(`[proxyfan] could not load persisted rules: ${error?.message ?? error}\n`);
  }

  phaseStart('watcher');
  // Start the sim watcher in the daemon (Phase 3.4).
  if (!args.skipTrust) await tools[INTERNAL_CAPTURE_CONTROL].start_sim_watcher({ interval: 5000 });
  phaseStart('control');
  // Publish readiness only after routing, trust and persisted rules are ready.
  ctrl = new ControlServer({ port: controlPort, tools, clientRegistry,
    onHeartbeat: client_id => tools[INTERNAL_ROUTING_CONTROL].renew(client_id, { sync: false }) });
  presenceTimer = setInterval(() => clientRegistry.sweep().catch(error => {
    logLine('daemon', 'presence sweep failed', { error_message: error.message });
  }), clientRegistry.sweepIntervalMs);
  presenceTimer.unref();
  await writePidFile(process.pid);
  await patchState({ ...await readProcessIdentity(process.pid), control_port: controlPort, daemon_proxy_port: proxyPort, pid: process.pid, runtime_role: 'daemon', runtime_entry: url.fileURLToPath(import.meta.url) });
  await ctrl.start();
  process.stderr.write(`[proxyfan] control plane listening on :${ctrl.port}\n`);
  await recordPreviousExit();
  phaseStart('ready');
  const readyDetails = { ...durations, proxy_port: engine.port, pac_port: pacServer.port ?? pacPort, control_port: ctrl.port };
  await recordRuntimeEvent('ready', { details: readyDetails });
  logLine('daemon', 'ready', readyDetails);
  // Claims may re-arm even with --no-routing; that flag only controls CLI domains.
  const routingController = tools[INTERNAL_ROUTING_CONTROL];
  const rearmAbort = new AbortController();
  void rearmRouting({ controller: routingController, signal: rearmAbort.signal }).catch(error => {
    logLine('daemon', 'routing re-arm failed', errorFields(error));
  });
  const stopRouting = routingController.stop;
  routingController.stop = async () => { rearmAbort.abort(); await stopRouting(); };
  } catch (error) {
    logLine('daemon', 'startup failed; rolling back', { phase, error_code: error?.code ?? null, error_message: error?.message ?? String(error) });
    await recordRuntimeEvent('startup_failed', { code: 1, reason: 'startup_failed', details: {
      phase, error_code: error?.code ?? null, error_message: error?.message ?? String(error),
    } }).catch(() => {});
    finishStartup();
    await shutdown(1, 'startup_failed');
    return;
  }
  finishStartup();

  // Keep the loop alive.
  setInterval(() => {}, 1 << 30);
}

// ---- CLI ----
function parseArgs(argv) {
  const args = { _: [], skipHostTrust: true, skipTrust: true };
  const value = (index, flag) => {
    const entry = argv[index];
    if (!entry || entry.startsWith('--')) throw new Error(`${flag} requires a value`);
    return entry;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--daemon') args.daemon = true;
    else if (a === '--require-daemon') args.requireDaemon = true;
    else if (a === '--in-process') args.inProcess = true;
    else if (a === '--allow-broad-routing') args.allowBroadRouting = true;
    else if (a === '--proxy-port')   args.proxyPort = Number(value(++i, a));
    else if (a === '--pac-port')     args.pacPort = Number(value(++i, a));
    else if (a === '--control-port') args.controlPort = Number(value(++i, a));
    else if (a === '--domains-file') args.domainsFile = path.resolve(value(++i, a));
    else if (a === '--domains')      args.domainsInline = value(++i, a);
    else if (a === '--network-service') args.networkService = value(++i, a);
    else if (a === '--no-trust-ca')  args.skipTrust = true;
    else if (a === '--trust-simulators') args.skipTrust = false;
    else if (a === '--no-host-trust') args.skipHostTrust = true;
    else if (a === '--trust-host-ca') args.skipHostTrust = false;
    else if (a === '--keep-ca') args.keepCa = true;
    else if (a === '--no-routing')   args.skipRouting = true;
    else if (a === '--allow-remote-proxy') args.allowRemoteProxy = true;
    else if (a === '--remote-allowlist') args.remoteAllowlist = value(++i, a).split(',').map(s => s.trim()).filter(Boolean);
    else if (a === '--remote-access-ttl') args.remoteAccessTtlSeconds = Number(value(++i, a));
    else if (a === '--capture-body-mode') args.captureBodyMode = value(++i, a);
    else if (a === '--enable-socks') args.enableSocks = true;
    else if (a === '--ca-key') args.caKeyPath = path.resolve(value(++i, a));
    else if (a === '--ca-cert') args.caCertPath = path.resolve(value(++i, a));
    else if (a === '--tls-passthrough') args.tlsPassthrough = value(++i, a).split(',').map(s => s.trim()).filter(Boolean);
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--client') args.client = value(++i, a);
    else if (a === '--upgrade') args.upgrade = true;
    else if (a === '--dry-run') args.dryRun = true;
    else if (a === '--force') args.force = true;
    else if (a === '--keep-clients') args.keepClients = true;
    else if (a === '--purge-runtime') args.purgeRuntime = true;
    else if (['init', 'install', 'uninstall', 'doctor', 'status', 'setup'].includes(a) && !args._.length) args._.push(a);
    else throw new Error(`Unknown argument: ${a}. Use --help for supported commands.`);
  }
  return args;
}

async function loadDomainsConfig(args) {
  // Returns { domains: string[], tls_passthrough: string[] }.
  if (args.domainsInline) {
    return { domains: args.domainsInline.split(',').map((s) => s.trim()).filter(Boolean), tls_passthrough: args.tlsPassthrough ?? [] };
  }
  if (args.domainsFile) {
    const raw = await fs.readFile(args.domainsFile, 'utf8');
    const data = JSON.parse(raw);
    if (Array.isArray(data)) return { domains: data, tls_passthrough: args.tlsPassthrough ?? [] };
    if (Array.isArray(data?.domains)) {
      return {
        domains: data.domains,
        tls_passthrough: args.tlsPassthrough ?? data.tls_passthrough ?? [],
      };
    }
    throw new Error(`domains file ${args.domainsFile} must be a JSON array or { "domains": [...] }`);
  }
  return { domains: [], tls_passthrough: args.tlsPassthrough ?? [] };
}

function validateCliArgs(args) {
  if ((args.client || args.upgrade || args.dryRun) && args._[0] !== 'init') throw new Error('--client, --upgrade and --dry-run require init.');
  if (args._[0] === 'init' && (Object.keys(args).some((key) => !['_', 'skipHostTrust', 'skipTrust', 'client', 'upgrade', 'dryRun', 'help', 'proxyPort', 'pacPort', 'controlPort'].includes(key))
    || !args.skipHostTrust || !args.skipTrust)) throw new Error('init only accepts --client, --upgrade, --dry-run, --proxy-port, --pac-port and --control-port. Use install for advanced daemon options.');
  if ((args.force || args.keepClients || args.purgeRuntime) && args._[0] !== 'uninstall') throw new Error('--force, --keep-clients and --purge-runtime require uninstall.');
  if (args.daemon && args._.length) throw new Error('--daemon cannot be combined with a subcommand.');
  if (args.requireDaemon && (args.daemon || args._.length)) throw new Error('--require-daemon is only supported by the stdio MCP client.');
  if (args.inProcess && (args.requireDaemon || args.daemon || args._.length)) throw new Error('--in-process is a standalone single-client development mode.');
  for (const [name, value] of [
    ['proxy-port', args.proxyPort], ['pac-port', args.pacPort], ['control-port', args.controlPort],
  ]) {
    if (value != null && (!Number.isInteger(value) || value < 1 || value > 65535)) {
      throw new Error(`--${name} must be an integer from 1 to 65535`);
    }
  }
  if (args.allowRemoteProxy && !args.remoteAllowlist?.length) {
    throw new Error('--allow-remote-proxy requires --remote-allowlist with one or more exact client IPs or CIDRs');
  }
  if (args.remoteAccessTtlSeconds != null
    && (!Number.isInteger(args.remoteAccessTtlSeconds) || args.remoteAccessTtlSeconds < 1 || args.remoteAccessTtlSeconds > 86_400)) {
    throw new Error('--remote-access-ttl must be an integer from 1 to 86400 seconds');
  }
  if (args.captureBodyMode != null && !['metadata_only', 'text', 'all'].includes(args.captureBodyMode)) {
    throw new Error('--capture-body-mode must be metadata_only, text, or all');
  }
  if ((args.caKeyPath == null) !== (args.caCertPath == null)) {
    throw new Error('--ca-key and --ca-cert must be provided together');
  }
}

function printHelp() {
  process.stderr.write(`proxyfan v${SERVER_VERSION} — local HTTP(S) debugging for mobile development

USAGE
  proxyfan init [--client name]    Install the service and connect a client (default claude)
  proxyfan init --dry-run          Preview setup without changing services or client files
  proxyfan init --upgrade          Upgrade an idle service; keep existing capture evidence
  proxyfan                         Run the thin stdio MCP bridge to the shared daemon
  proxyfan --in-process            Explicit single-client development engine
  proxyfan --require-daemon        Shared-daemon MCP client; never owns capture or routing
  proxyfan --daemon [opts]         Long-lived daemon (manages proxy, PAC, sim trust, control plane)
  proxyfan doctor                  Inspect ports, stop only a verified stale daemon, restore recorded PAC state
  proxyfan install [opts]          Install LaunchAgent for persistent daemon (~/Library/LaunchAgents)
  proxyfan uninstall               Remove the LaunchAgent
  proxyfan status                  Daemon + LaunchAgent + handshake state
  proxyfan setup                   Friendly interactive capture setup; app-only by default

INIT OPTIONS
  --client <name>          claude (default), codex, cursor, claude-desktop or json
  --dry-run                Print the plan without changing service/client files
  --upgrade                Replace an idle service; plain init reuses healthy capture
  --proxy-port <n>         Use another proxy port when ${PROXY_PORT_DEFAULT} is taken (also --pac-port, --control-port)

DAEMON OPTIONS
  --proxy-port <n>          Proxy port (default ${PROXY_PORT_DEFAULT})
  --pac-port <n>            PAC server port (default ${PAC_PORT_DEFAULT})
  --control-port <n>        Daemon control plane port (default ${DEFAULT_CONTROL_PORT})
  --domains-file <path>     JSON file: { "domains": ["*.example.com", ...], "tls_passthrough": [...] }
  --domains <list>          Comma-separated host globs (overrides --domains-file)
  --network-service <name>  macOS service (default: primary IPv4/IPv6 service)
  --allow-broad-routing     Explicitly permit all-host domain globs
  --no-routing              Start proxy only; skip PAC + networksetup
  --allow-remote-proxy      Accept allowlisted LAN proxy clients for a bounded time
  --remote-allowlist <list> Comma-separated exact client IPs/CIDRs (required with remote access)
  --remote-access-ttl <s>   Revoke remote access after 1-86400 seconds (default 3600)
  --capture-body-mode <m>   metadata_only, text (default), or all (requires sensitive grant)
  --enable-socks            Accept SOCKS clients on the local proxy listener
  --ca-key <path>           Custom CA private key (must be paired with --ca-cert)
  --ca-cert <path>          Custom CA certificate (must be paired with --ca-key)
  --no-trust-ca             Skip simctl CA trust step
  --trust-simulators        Explicitly enable automatic trust on booted Simulators (off by default)
  --no-host-trust           Do not add the CA to the user login keychain (use narrow --domains)
  --trust-host-ca           Explicitly allow Mac CA trust setup (off by default)
  --tls-passthrough <list>  Comma-separated hostnames to tunnel raw (cert-pinned hosts)

UNINSTALL OPTIONS
  --keep-ca                 Keep the proxyfan CA in the user login keychain
  --keep-clients            Keep the client entries init added (removed by default)
  --purge-runtime           Also delete the installed runtime copies (never captures or the CA)
  --force                   Uninstall even while a capture is running

State lives in ${STATE_DIR}.
`);
}

async function runDoctor() {
  const sweep = await doctorSweep();
  const stale = await isStateStale();
  let networkReset = null;
  if (stale) {
    networkReset = await defensiveNetworkResetAllServices();
    if (!networkReset.failed?.length) await clearState();
  }
  process.stdout.write(JSON.stringify({ ...sweep, state_was_stale: stale, network_reset: networkReset }, null, 2) + '\n');
}

async function runInstall(args, { quiet = false, stat = fs.stat, preflight = true } = {}) {
  // Fail before generating/trusting a CA, staging a runtime or activating jobs.
  try {
    await validateCustomCaPaths({ keyPath: args.caKeyPath, certPath: args.caCertPath, stat });
    if (preflight) {
      // A running daemon owns its ports already; reinstalling over it checks Node only.
      const handshake = await readHandshake();
      const running = handshake ? await probeDaemon(handshake.controlUrl, handshake.token) : false;
      const checks = await installPreflight({ ports: running ? {} : definedPorts(args) });
      if (!checks.ok) throw Object.assign(new Error(checks.problems.map((problem) => [problem.message, problem.fix].filter(Boolean).join(' ')).join('\n')),
        { code: checks.problems[0].code, details: { problems: checks.problems } });
      for (const warning of checks.warnings ?? []) process.stderr.write(`Warning: ${warning.message}${warning.fix ? ` ${warning.fix}` : ''}\n`);
    }
  } catch (error) {
    process.stderr.write(JSON.stringify({ code: error.code, message: error.message,
      details: error.details, recovery: error.recovery }) + '\n');
    throw error;
  }
  connectionAttemptTimeout();
  const serverPath = url.fileURLToPath(import.meta.url);
  const installRouting = await loadDomainsConfig(args);
  if (!args.skipRouting && installRouting.domains.length) validateRoutingDomains(installRouting.domains, { allowBroad: args.allowBroadRouting === true });
  if (!args.skipRouting && args.skipHostTrust && installRouting.domains.includes('*')) {
    throw new Error('--no-host-trust requires narrow --domains/--domains-file or --no-routing');
  }
  if (!args.caCertPath) await ensureCA();
  const activeCaCert = args.caCertPath ?? CA_CERT;
  let hostCertificate = { status: 'skipped' };
  if (!args.skipHostTrust) {
    hostCertificate = await setupHostCertificate(activeCaCert);
    if (!hostCertificate.ok || !hostCertificate.trusted) {
      throw new Error(hostCertificate.recovery ?? hostCertificate.error ?? 'host CA trust could not be verified');
    }
  }
  const extraArgs = [];
  if (args.skipTrust) extraArgs.push('--no-trust-ca');
  if (args.skipHostTrust) extraArgs.push('--no-host-trust');
  if (args.skipRouting) extraArgs.push('--no-routing');
  if (args.allowBroadRouting) extraArgs.push('--allow-broad-routing');
  if (args.allowRemoteProxy) extraArgs.push('--allow-remote-proxy');
  if (args.remoteAllowlist?.length) extraArgs.push('--remote-allowlist', args.remoteAllowlist.join(','));
  if (args.remoteAccessTtlSeconds) extraArgs.push('--remote-access-ttl', String(args.remoteAccessTtlSeconds));
  if (args.captureBodyMode) extraArgs.push('--capture-body-mode', args.captureBodyMode);
  if (args.enableSocks) extraArgs.push('--enable-socks');
  if (args.caKeyPath) extraArgs.push('--ca-key', args.caKeyPath);
  if (args.caCertPath) extraArgs.push('--ca-cert', args.caCertPath);
  if (args.networkService) extraArgs.push('--network-service', args.networkService);
  if (installRouting.domains.length) extraArgs.push('--domains', installRouting.domains.join(','));
  if (installRouting.tls_passthrough.length) extraArgs.push('--tls-passthrough', installRouting.tls_passthrough.join(','));
  const out = await installLaunchAgent({
    nodeBin: process.execPath,
    serverPath,
    proxyPort: args.proxyPort,
    pacPort: args.pacPort,
    controlPort: args.controlPort,
    extraArgs,
  });
  const result = { installed: true, host_certificate: hostCertificate, ...out };
  if (!quiet) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  return result;
}

// Ports given on the command line, without undefined keys that would hide defaults.
function definedPorts(args) {
  return Object.fromEntries([['proxy', args.proxyPort], ['pac', args.pacPort], ['control', args.controlPort]].filter(([, port]) => port != null));
}

async function runUninstall(args) {
  const out = await uninstallService({ force: args.force === true, keepClients: args.keepClients === true,
    keepCa: args.keepCa === true, purgeRuntime: args.purgeRuntime === true });
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
}

async function runStatus() {
  const la = await launchAgentStatus();
  const state = await readState();
  const pid = await readPidFile();
  const handshake = await readHandshake();
  let daemonAlive = false;
  if (handshake) daemonAlive = await probeDaemon(handshake.controlUrl, handshake.token);
  const health = await installHealth();
  process.stdout.write(JSON.stringify({
    launch_agent: la,
    state,
    pid_file: pid,
    handshake_present: !!handshake,
    daemon_alive: daemonAlive,
    health,
  }, null, 2) + '\n');
  const failed = health.checks.filter((check) => !check.ok);
  process.stderr.write(failed.length ? `ProxyFan needs attention: ${failed.map((check) => check.id).join(', ')}. See "health" above for fixes.\n` : 'ProxyFan is healthy.\n');
  if (!health.ok) process.exitCode = 1;
}

async function runSetup() {
  if (!process.stdin.isTTY) throw Object.assign(new Error('Interactive setup needs a terminal. Use the set-up-capture MCP prompt in chat instead.'), { code: 'INTERACTIVE_TERMINAL_REQUIRED' });
  const handshake = await readHandshake();
  if (!handshake || !await probeDaemon(handshake.controlUrl, handshake.token)) {
    throw new Error('Install or start the shared service first with: npx --yes proxyfan@latest init');
  }
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  try {
    await runCaptureSetup({ ask: (question) => terminal.question(question), write: (message) => process.stdout.write(message),
      call: (tool, args) => callDaemon({ ...handshake, tool, args }) });
  } finally { terminal.close(); }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  validateCliArgs(args);
  if (args.help) { printHelp(); return; }
  const cmd = args._[0];
  if (cmd === 'init') {
    const ports = definedPorts(args);
    const result = await initializePackage({ client: args.client, upgrade: args.upgrade, dryRun: args.dryRun, ports }, {
      install: async (previous) => runInstall({ skipRouting: true, skipTrust: true, skipHostTrust: true,
        ...(previous ? { proxyPort: previous.port, captureBodyMode: previous.capture_storage_policy,
          tlsPassthrough: previous.tls_passthrough, enableSocks: previous.socks_enabled,
          controlPort: Number(new URL((await readHandshake()).controlUrl).port) } : {}),
        // Ports named on the command line win over the previous service's.
        ...(args.proxyPort != null ? { proxyPort: args.proxyPort } : {}),
        ...(args.pacPort != null ? { pacPort: args.pacPort } : {}),
        ...(args.controlPort != null ? { controlPort: args.controlPort } : {}),
      }, { quiet: true, preflight: false }),
    });
    if (args.dryRun || result.client?.status === 'manual') process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    else {
      process.stdout.write(`ProxyFan ${result.service.version} ready. Service ${result.service.status}.\n`);
      process.stdout.write(`${args.client ?? 'claude'}: ${result.client.status} (${result.client.config_path})\n`);
      if (result.client.backup_path) process.stdout.write(`Previous client configuration: ${result.client.backup_path}\n`);
      process.stdout.write(`State: ${result.state_directory}${result.legacy_state_directory ? ' (kept from an earlier install)' : ''}\n`);
      for (const warning of result.preflight_warnings ?? []) process.stdout.write(`Warning: ${warning.message}${warning.fix ? ` ${warning.fix}` : ''}\n`);
      if (result.update_available) process.stdout.write(`${result.update_available}\n`);
      process.stdout.write(`${result.next_action}\n`);
      process.stdout.write('Check: npx --yes proxyfan@latest status\nRemove: npx --yes proxyfan@latest uninstall\n');
    }
    return;
  }
  if (cmd === 'setup') {
    if (process.argv.slice(2).length !== 1) throw new Error('Setup is interactive. Choose capture options in its questions instead of passing daemon flags.');
    await runSetup(); return;
  }
  if (cmd === 'doctor')    { await runDoctor(); return; }
  if (cmd === 'install')   { await runInstall(args); return; }
  if (cmd === 'uninstall') { await runUninstall(args); return; }
  if (cmd === 'status')    { await runStatus(); return; }
  if (args.daemon)         { await runDaemon(args); return; }
  if (args.inProcess) await runStdio();
  else await import('./client.mjs');
}

main().catch((e) => {
  const detail = process.argv.includes('setup') || process.argv.includes('init') ? e?.message || String(e) : e?.stack || e;
  process.stderr.write(`[proxyfan] fatal: ${detail}\n`);
  process.exit(1);
});
