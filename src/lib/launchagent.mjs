// LaunchAgent install/uninstall — per-user, no root needed. Files live under
// ~/Library/LaunchAgents. We bootstrap with `launchctl bootstrap gui/$UID`
// (modern domain) which keeps the daemon alive across terminal closes,
// MCP-server restarts, and Claude Code restarts.

import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { STATE_DIR } from './config.mjs';
import { serviceEnvironment } from './environment.mjs';
import { readHandshake, atomicWriteFile, assertRealServiceCommandAllowed, assertServiceFileAllowed } from './state.mjs';
import { probeDaemon } from './control.mjs';
import { stageDaemonRuntime, pruneDaemonRuntimes, publishDaemonRuntime, publishNodeLink, nodeLinkPath } from './runtime-install.mjs';
import { readLastStartupFailure } from './runtime-identity.mjs';
import lockfile from 'proper-lockfile';
import { activateServiceFiles } from './service-install.mjs';

const execFileP = promisify(execFile);
const LAUNCHCTL_OPTIONS = { timeout: 30_000, maxBuffer: 1024 * 1024 };
// bootout waits for the daemon's ExitTimeOut (30 s); give it room to drain.
export function launchctlOptions(args) { return args[0] === 'bootout' ? { ...LAUNCHCTL_OPTIONS, timeout: 45_000 } : LAUNCHCTL_OPTIONS; }
async function realLaunchctl(args, options = LAUNCHCTL_OPTIONS) {
  assertRealServiceCommandAllowed();
  return execFileP('launchctl', args, options);
}

const LABEL = 'dev.proxyfan.daemon';
const GUARDIAN_LABEL = 'dev.proxyfan.guardian';
export const LEGACY_SERVICE_LABELS = Object.freeze([
  'dev.proxy-mate.daemon', 'dev.proxy-mate.guardian',
  'dev.proxy-mcp.daemon', 'dev.proxy-mcp.guardian', 'com.almosafer.proxy-mcp',
]);
const PLIST_DIR = path.join(os.homedir(), 'Library', 'LaunchAgents');
const PLIST_PATH = path.join(PLIST_DIR, `${LABEL}.plist`);
function legacyServices(directory = PLIST_DIR) {
  return LEGACY_SERVICE_LABELS.map((label) => ({ label, plistPath: path.join(directory, `${label}.plist`) }));
}
const GUARDIAN_PLIST_PATH = path.join(PLIST_DIR, `${GUARDIAN_LABEL}.plist`);
const LOG_DIR = path.join(STATE_DIR, 'logs');

export { LABEL, PLIST_PATH, GUARDIAN_LABEL, GUARDIAN_PLIST_PATH };

export function plistXml({ programArgs, environment = {}, label = LABEL, logPrefix = 'daemon', processType = 'Standard' }) {
  const argsXml = programArgs.map((a) => `    <string>${escapeXml(a)}</string>`).join('\n');
  const env = {
    PATH: '/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin',
    ...environment,
    PROXYFAN_HOME: STATE_DIR,
  };
  const envXml = Object.entries(env).map(([key, value]) => `    <key>${escapeXml(key)}</key><string>${escapeXml(value)}</string>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escapeXml(label)}</string>
  <key>ProgramArguments</key>
  <array>
${argsXml}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>WorkingDirectory</key>
  <string>${escapeXml(path.dirname(path.dirname(programArgs[1])))}</string>
  <key>ExitTimeOut</key>
  <integer>${label === LABEL ? 30 : 20}</integer>
  <key>ProcessType</key>
  <string>${escapeXml(processType)}</string>
  <key>StandardOutPath</key>
  <string>${escapeXml(path.join(LOG_DIR, `${logPrefix}.out.log`))}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(path.join(LOG_DIR, `${logPrefix}.err.log`))}</string>
  <key>EnvironmentVariables</key>
  <dict>
${envXml}
  </dict>
</dict>
</plist>
`;
}

function escapeXml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export async function installLaunchAgent(options, dependencies = {}) {
  await fs.mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
  const release = await lockfile.lock(path.join(STATE_DIR, 'install'), { realpath: false, stale: 30_000, update: 5_000 });
  try { return await installLaunchAgentUnlocked(options, dependencies); }
  finally { await release(); }
}

async function installLaunchAgentUnlocked({ nodeBin, serverPath, domainsFile, proxyPort, pacPort, controlPort, extraArgs = [], readinessTimeoutMs = 45000 }, {
  plistDir = PLIST_DIR, stage = stageDaemonRuntime, read = readHandshake,
  run = (args) => realLaunchctl(args, launchctlOptions(args)),
  ready = waitForDaemonReady, publish = publishDaemonRuntime, prune = pruneDaemonRuntimes, link = publishNodeLink,
} = {}) {
  const plistPath = path.join(plistDir, `${LABEL}.plist`);
  const guardianPlistPath = path.join(plistDir, `${GUARDIAN_LABEL}.plist`);
  await fs.mkdir(plistDir, { recursive: true });
  await fs.mkdir(LOG_DIR, { recursive: true });
  const runtime = await stage({ serverPath });
  // Plists name STATE_DIR/bin/node, so removing a version-manager Node later
  // needs only init --upgrade (which re-points the link), not new plists.
  const nodeTarget = await stableNodePath(nodeBin || process.execPath);
  const previousNode = await fs.readlink(nodeLinkPath()).catch(() => null);
  const programArgs = [
    await link(nodeTarget),
    runtime.serverPath,
    '--daemon',
  ];
  if (proxyPort) programArgs.push('--proxy-port', String(proxyPort));
  if (pacPort)   programArgs.push('--pac-port', String(pacPort));
  if (controlPort) programArgs.push('--control-port', String(controlPort));
  if (domainsFile) programArgs.push('--domains-file', path.resolve(domainsFile));
  for (const a of extraArgs) programArgs.push(a);

  const environment = { ...serviceEnvironment(), PROXYFAN_PAC_HOST: 'guardian', PROXYFAN_PAC_PORT: String(pacPort ?? 8081) };
  // Retain the previous CWD authorization boundary for explicit fixture reads.
  // Files under protected folders may still require macOS user permission.
  environment.PROXYFAN_ALLOWED_PATHS = [runtime.sourceRoot, environment.PROXYFAN_ALLOWED_PATHS].filter(Boolean).join(path.delimiter);
  const previousHandshake = await read();
  const since = Date.now();
  const guardianArgs = [programArgs[0], path.join(runtime.directory, 'src/guardian.mjs')];
  // The daemon serves interactive Simulator traffic: Background throttles it
  // under build load (see man launchd.plist, ProcessType).
  let mcpServerPath;
  try { mcpServerPath = await activateServiceFiles({
    services: [
      { label: LABEL, plistPath, xml: plistXml({ programArgs, environment, processType: 'Interactive' }) },
      { label: GUARDIAN_LABEL, plistPath: guardianPlistPath,
        xml: plistXml({ programArgs: guardianArgs, environment, label: GUARDIAN_LABEL, logPrefix: 'guardian', processType: 'Standard' }) },
    ],
    retired: legacyServices(plistDir).filter((service) => existsSync(service.plistPath)),
    domain: `gui/${process.getuid()}`,
    run,
    ready: () => ready({ previousToken: previousHandshake?.token, timeoutMs: readinessTimeoutMs, since }),
    publish: () => publish(runtime.directory),
  }); } catch (error) {
    // A failed build must not displace the previous healthy snapshot in
    // retention. Preserve it only when recovery itself needs investigation.
    if (error.details?.rollback_restored) {
      await fs.rm(runtime.directory, { recursive: true, force: true }).catch(() => {});
      if (previousNode !== nodeTarget) await (previousNode ? link(previousNode) : fs.rm(nodeLinkPath(), { force: true })).catch(() => {});
    }
    throw error;
  }
  await prune(runtime.directory).catch((error) => process.stderr.write(`[proxyfan] old runtime cleanup failed: ${error.message}\n`));
  return { plistPath, label: LABEL, programArgs, runtime_directory: runtime.directory,
    mcp_server_path: mcpServerPath, mcp_client_path: path.join(path.dirname(mcpServerPath), 'client.mjs'),
    guardian: { label: GUARDIAN_LABEL, plistPath: guardianPlistPath }, ready: true };
}

export async function stableNodePath(executable) {
  const real = await fs.realpath(executable);
  for (const candidate of ['/opt/homebrew/opt/node@24/bin/node', '/opt/homebrew/opt/node@22/bin/node', '/opt/homebrew/bin/node', '/usr/local/bin/node']) {
    if (await fs.realpath(candidate).catch(() => null) === real) return candidate;
  }
  return path.resolve(executable);
}

export async function waitForDaemonReady({ previousToken, timeoutMs = 45_000, since = Date.now(),
  read = readHandshake, probe = probeDaemon, readFailure = readLastStartupFailure,
} = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const handshake = await read();
    if (handshake && handshake.token !== previousToken && await probe(handshake.controlUrl, handshake.token)) return true;
    // The daemon journals why it exited; launchd would only retry it every 10 s.
    const failure = await readFailure({ since }).catch(() => null);
    if (failure) throw Object.assign(new Error(`The service could not start (${failure.phase ?? 'startup'}): ${failure.error_message ?? 'see the daemon log'}`),
      { code: failure.error_code ?? 'DAEMON_STARTUP_FAILED' });
    await new Promise((resolve) => setTimeout(resolve, Math.min(250, Math.max(1, deadline - Date.now()))));
  }
  throw Object.assign(new Error(`LaunchAgent was loaded but did not become ready. Check ${path.join(LOG_DIR, 'daemon.err.log')} and run npx --yes proxyfan@latest status.`), { code: 'DAEMON_STARTUP_TIMEOUT' });
}

// Options a service was installed with (after node, server path and --daemon),
// or null when no daemon plist exists. Reads the newest-label plist first.
export async function readInstalledDaemonArgs({ plistPath } = {}) {
  const candidates = plistPath ? [plistPath] : [PLIST_PATH, ...legacyServices()
    .filter((service) => !service.label.endsWith('.guardian')).map((service) => service.plistPath)];
  for (const file of candidates) {
    let xml;
    try { xml = await fs.readFile(file, 'utf8'); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    const array = xml.match(/<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/)?.[1] ?? '';
    const args = [...array.matchAll(/<string>([\s\S]*?)<\/string>/g)].map(([, value]) => unescapeXml(value));
    return args.slice(2).filter((arg) => arg !== '--daemon');
  }
  return null;
}

function unescapeXml(s) {
  return s.replace(/&quot;/g, '"').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&');
}

// Takes the install lock, confirms each bootout with `launchctl print` and keeps
// the plist of a job that is still loaded, so running uninstall again can retry.
export async function uninstallLaunchAgent({ plistDir = PLIST_DIR, stateDir = STATE_DIR, uid = process.getuid(),
  run = (args) => realLaunchctl(args, launchctlOptions(args)) } = {}) {
  const services = [GUARDIAN_LABEL, LABEL, ...LEGACY_SERVICE_LABELS.toReversed()]
    .map((label) => ({ label, plistPath: path.join(plistDir, `${label}.plist`) }));
  const removed = [];
  const stillLoaded = [];
  const failed = [];
  if (!services.some((service) => existsSync(service.plistPath))) return { removed: false, reason: 'not installed', plistPaths: removed, still_loaded: stillLoaded, failed };
  let release = null;
  try { release = await lockfile.lock(path.join(stateDir, 'install'), { realpath: false, stale: 30_000, update: 5_000 }); }
  catch (error) {
    if (error.code === 'ELOCKED') throw Object.assign(new Error('An install is running. Wait for it to finish, then run uninstall again.'), { code: 'INSTALL_IN_PROGRESS' });
    // No state directory means no install holds the lock; do not create one.
    if (error.code !== 'ENOENT') throw error;
  }
  try {
    for (const { label, plistPath } of services) {
      if (!existsSync(plistPath)) continue;
      assertServiceFileAllowed(plistPath);
      try { await run(['bootout', `gui/${uid}`, plistPath]); } catch { /* confirmed below */ }
      let loaded = false;
      try { await run(['print', `gui/${uid}/${label}`]); loaded = true; } catch { /* not loaded */ }
      if (loaded) { stillLoaded.push(label); continue; }
      try { await fs.unlink(plistPath); removed.push(plistPath); }
      catch (error) { if (error.code !== 'ENOENT') failed.push({ plistPath, code: error.code, error: error.message }); }
    }
  } finally { await release?.(); }
  return { removed: removed.length > 0, plistPaths: removed, still_loaded: stillLoaded, failed };
}

export async function launchAgentStatus() {
  const active = [{ label: LABEL, plistPath: PLIST_PATH }, ...legacyServices().filter((service) => !service.label.endsWith('.guardian'))]
    .find((service) => existsSync(service.plistPath));
  if (!active) return { installed: false };
  const { label: activeLabel, plistPath: activePath } = active;
  try {
    const { stdout } = await realLaunchctl(['print', `gui/${process.getuid()}/${activeLabel}`], LAUNCHCTL_OPTIONS);
    return { installed: true, plistPath: activePath, label: activeLabel, legacy: activeLabel !== LABEL, launchctl_state: stdout.slice(0, 400) };
  } catch (e) {
    return { installed: true, plistPath: activePath, label: activeLabel, legacy: activeLabel !== LABEL, launchctl_state: `not loaded (${e?.message ?? e})` };
  }
}
