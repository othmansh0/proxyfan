// `proxyfan uninstall`: removes the LaunchAgents, the client entries this state
// directory added (unless keepClients) and the login-keychain CA (unless keepCa),
// then reports what it leaves behind with the command that removes each item.
// server.mjs only parses flags and prints the result.

import { promises as fs } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { STATE_DIR, PROXY_PORT_DEFAULT, PAC_PORT_DEFAULT } from './config.mjs';
import { readHandshake } from './state.mjs';
import { callDaemon, probeDaemon } from './control.mjs';
import { uninstallLaunchAgent } from './launchagent.mjs';
import { removeHostCertificate } from './host-cert.mjs';
import { scanPorts as scanListeningPorts } from './doctor.mjs';
import { clientRegistrationPlan, unregisterClient } from './client-registration.mjs';

const execFileP = promisify(execFile);
const CLI = 'npx --yes proxyfan@latest';
const CLIENTS = ['claude', 'cursor', 'claude-desktop', 'codex'];
// Dependencies whose defaults reach the real Mac: the LaunchAgents, keychain,
// system proxy, listening ports, running daemon and the user's client configs.
const REAL_DEFAULTS = ['daemonStatus', 'uninstallAgent', 'readRouting', 'scanPorts', 'removeCa', 'home', 'env'];

export async function runUninstall({ force = false, keepClients = false, keepCa = false, purgeRuntime = false } = {}, deps = {}) {
  if (process.env.NODE_TEST_CONTEXT) {
    const missing = REAL_DEFAULTS.filter((key) => !(key in deps));
    if (missing.length) throw Object.assign(new Error(`Refusing real uninstall defaults inside a test run; inject ${missing.join(', ')}.`), { code: 'REAL_DEFAULTS_BLOCKED' });
  }
  const {
    stateDir = STATE_DIR, home = os.homedir(), env = process.env,
    daemonStatus = readDaemonStatus, uninstallAgent = uninstallLaunchAgent,
    readRouting = readSystemProxy, scanPorts = scanListeningPorts,
    removeCa = () => removeHostCertificate(path.join(stateDir, 'ca/cert.pem')),
    plan = clientRegistrationPlan, unregister = unregisterClient, measure = directorySize,
  } = deps;

  let daemon;
  try { daemon = await daemonStatus(); }
  catch (error) {
    if (!force) throw Object.assign(new Error(`Could not read capture status (${error.message}). Stop capture first, or run uninstall again with --force.`), { code: 'CAPTURE_STATUS_UNKNOWN' });
  }
  const busy = Boolean(daemon?.status && captureBusy(daemon.status));
  if (busy && !force) {
    throw Object.assign(new Error('Capture is running. Stop capture and finish its task, then run uninstall again, or pass --force.'), { code: 'CAPTURE_BUSY' });
  }

  const agent = await uninstallAgent();
  const ports = [...new Set([PROXY_PORT_DEFAULT, PAC_PORT_DEFAULT, daemon?.status?.port].filter(Number.isInteger))];
  let routingLeft = null;
  let routingError;
  try { routingLeft = loopbackProxies(await readRouting(), ports); }
  catch (error) { routingError = error.message; }
  const listenersLeft = await scanPorts(ports).catch(() => null);

  const leftBehind = [];
  for (const label of agent.still_loaded ?? []) {
    leftBehind.push({ item: 'launch_agent', label, reason: 'still loaded after bootout', remove: `launchctl bootout gui/$(id -u)/${label}` });
  }
  for (const failure of agent.failed ?? []) {
    leftBehind.push({ item: 'launch_agent_plist', path: failure.plistPath, reason: failure.error, remove: `rm ${quote(failure.plistPath)}` });
  }

  const clientsRemoved = [];
  if (keepClients) {
    leftBehind.push({ item: 'client_registrations', reason: '--keep-clients', remove: `${CLI} uninstall` });
  } else {
    for (const client of CLIENTS) {
      let registration;
      try { registration = await plan({ client, home, stateDir, env }); }
      catch (error) {
        // Only Codex plans fail before reading a file (its CLI is missing).
        const config = path.join(env.CODEX_HOME ? path.resolve(env.CODEX_HOME) : path.join(home, '.codex'), 'config.toml');
        if (await exists(config)) leftBehind.push({ item: 'client_entry', client, config_path: config, reason: error.message, remove: 'codex mcp remove proxyfan' });
        continue;
      }
      try {
        const result = await unregister(registration);
        if (result.status === 'removed') clientsRemoved.push({ client, config_path: result.config_path, removed: result.removed, backup_path: result.backup_path });
        if (result.kept?.length) {
          leftBehind.push({ item: 'client_entry', client, config_path: result.config_path, names: result.kept,
            reason: 'Not installed by this state directory; kept.', remove: removeEntryHint(client, result.config_path, result.kept) });
        }
      } catch (error) {
        leftBehind.push({ item: 'client_entry', client, config_path: registration.config_path, reason: error.message,
          remove: removeEntryHint(client, registration.config_path, ['proxyfan']) });
      }
    }
  }

  const hostCertificate = keepCa ? { removed: false, reason: '--keep-ca' } : await removeCa();
  if (keepCa || hostCertificate.code) {
    const fingerprint = hostCertificate.fingerprint_sha256 ?? await caFingerprint(path.join(stateDir, 'ca/cert.pem'));
    leftBehind.push({ item: 'host_ca', reason: hostCertificate.reason ?? hostCertificate.error,
      remove: fingerprint ? `security delete-certificate -Z ${fingerprint.toUpperCase()} ~/Library/Keychains/login.keychain-db`
        : 'Delete the "proxyfan CA" certificate from the login keychain in Keychain Access.' });
  }

  const runtime = path.join(stateDir, 'runtime');
  let runtimePurged = false;
  if (purgeRuntime && !(agent.still_loaded ?? []).length) {
    await fs.rm(runtime, { recursive: true, force: true });
    runtimePurged = true;
  }
  if (routingLeft?.length) {
    leftBehind.push({ item: 'system_proxy', entries: routingLeft, reason: 'The Mac proxy settings still point at a proxyfan port.',
      remove: 'networksetup -setautoproxystate "<network service>" off; networksetup -setwebproxystate "<network service>" off; networksetup -setsecurewebproxystate "<network service>" off' });
  }
  if (!runtimePurged && await exists(runtime)) {
    leftBehind.push({ item: 'runtime', path: runtime, size_bytes: await measure(runtime), remove: `rm -rf ${quote(runtime)}` });
  }
  if (await exists(stateDir)) {
    leftBehind.push({ item: 'state_directory', path: stateDir, size_bytes: await measure(stateDir),
      reason: 'Captures, the CA key, rules and configuration backups.', remove: `rm -rf ${quote(stateDir)}` });
  }
  leftBehind.push({ item: 'simulator_ca', reason: 'The proxyfan CA stays trusted in Simulators where it was installed.',
    remove: 'xcrun simctl keychain <udid> reset (removes every certificate added to that Simulator)' });

  return { uninstalled: true, forced: busy || undefined, launch_agent: agent,
    routing_left: routingLeft, ...(routingError ? { routing_check_error: routingError } : {}), listeners_left: listenersLeft,
    clients_removed: clientsRemoved, host_certificate: hostCertificate, runtime_purged: runtimePurged, left_behind: leftBehind };
}

function captureBusy(status) {
  return Boolean(status.routing_active || status.breakpoints?.pending_count || status.capture_scope?.mode === 'app' || status.capture_lease?.active);
}

async function readDaemonStatus() {
  const handshake = await readHandshake();
  if (!handshake || !await probeDaemon(handshake.controlUrl, handshake.token)) return null;
  return { status: await callDaemon({ ...handshake, tool: 'get_proxy_status' }) };
}

// Read-only: `scutil --proxy` prints the effective system proxy dictionary.
async function readSystemProxy() {
  return (await execFileP('/usr/sbin/scutil', ['--proxy'], { timeout: 5000 })).stdout;
}

// Entries of `scutil --proxy` output that still send traffic to a loopback
// proxyfan port. Other local proxies (for example on 8888) are not ours.
export function loopbackProxies(text, ports) {
  const values = Object.fromEntries([...String(text).matchAll(/^\s*([A-Za-z]+)\s*:\s*(.*?)\s*$/gm)].map((match) => [match[1], match[2]]));
  const loopback = (host) => ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(String(host).toLowerCase());
  const left = [];
  for (const [kind, prefix] of [['http', 'HTTP'], ['https', 'HTTPS'], ['socks', 'SOCKS']]) {
    if (values[`${prefix}Enable`] === '1' && loopback(values[`${prefix}Proxy`]) && ports.includes(Number(values[`${prefix}Port`]))) {
      left.push({ kind, value: `${values[`${prefix}Proxy`]}:${values[`${prefix}Port`]}` });
    }
  }
  if (values.ProxyAutoConfigEnable === '1') {
    try {
      const url = new URL(values.ProxyAutoConfigURLString);
      if (loopback(url.hostname) && ports.includes(Number(url.port))) left.push({ kind: 'pac', value: values.ProxyAutoConfigURLString });
    } catch { /* not a URL */ }
  }
  return left;
}

function removeEntryHint(client, configPath, names) {
  return client === 'codex' ? names.map((name) => `codex mcp remove ${name}`).join('; ')
    : `Edit ${configPath} and delete ${names.map((name) => `mcpServers.${name}`).join(', ')}.`;
}

async function caFingerprint(file) {
  try { return new X509Certificate(await fs.readFile(file)).fingerprint256.replaceAll(':', ''); }
  catch { return null; }
}

async function exists(file) {
  return fs.access(file).then(() => true, () => false);
}

async function directorySize(directory) {
  let total = 0;
  let entries;
  try { entries = await fs.readdir(directory, { withFileTypes: true }); }
  catch { return null; }
  for (const entry of entries) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) total += await directorySize(file) ?? 0;
    else total += (await fs.lstat(file).catch(() => ({ size: 0 }))).size;
  }
  return total;
}

function quote(value) {
  return `'${String(value).replaceAll("'", `'\\''`)}'`;
}
