// Read-only answer to "is my install healthy?": one pass/fail line per check,
// each failure with the command that fixes it. server.mjs `status` prints it.

import { promises as fs, constants } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { STATE_DIR, PAC_PORT_DEFAULT, CONTROL_PORT_DEFAULT } from './config.mjs';
import { readHandshake } from './state.mjs';
import { callDaemon, probeDaemon } from './control.mjs';
import { launchAgentStatus } from './launchagent.mjs';
import { clientRegistrationPlan, readClientEntry } from './client-registration.mjs';

const CLI = 'npx --yes proxyfan@latest';
const CLIENTS = ['claude', 'cursor', 'claude-desktop', 'codex'];
// Defaults that read the real Mac: launchd, the running daemon, the user's
// client configs and PATH (Codex CLI).
const REAL_DEFAULTS = ['agentStatus', 'probe', 'call', 'home', 'env'];

export async function installHealth(deps = {}) {
  if (process.env.NODE_TEST_CONTEXT) {
    const missing = REAL_DEFAULTS.filter((key) => !(key in deps));
    if (missing.length) throw Object.assign(new Error(`Refusing real health-check defaults inside a test run; inject ${missing.join(', ')}.`), { code: 'REAL_DEFAULTS_BLOCKED' });
  }
  const {
    stateDir = STATE_DIR, home = os.homedir(), env = process.env,
    agentStatus = launchAgentStatus, readPlist = (agent) => agent.plistPath ? fs.readFile(agent.plistPath, 'utf8') : null,
    probe = probeRunningDaemon, call = callRunningDaemon,
    plan = clientRegistrationPlan, readClientConfig = readClientEntry,
    exists = (file, mode = constants.F_OK) => fs.access(file, mode).then(() => true, () => false),
  } = deps;
  const checks = [];
  const add = (id, ok, detail, fix, extra = {}) => checks.push({ id, ok, detail, ...(ok ? {} : { fix }), ...extra });
  const init = `${CLI} init --upgrade`;

  const agent = await agentStatus();
  const loaded = Boolean(agent.installed && !String(agent.launchctl_state ?? '').startsWith('not loaded'));
  add('launch_agent_loaded', loaded, agent.installed ? `${agent.label}: ${loaded ? 'loaded' : 'not loaded'}` : 'No LaunchAgent is installed.',
    agent.installed ? init : `${CLI} init --client claude`);

  const reachable = await probe().catch(() => false);
  add('daemon_reachable', reachable, reachable ? 'The service answers.' : 'The service does not answer.',
    `Check ${path.join(stateDir, 'logs/daemon.err.log')}, then run ${init}`);

  const programArgs = agent.installed ? plistProgramArguments(await readPlist(agent).catch(() => null)) : [];
  const node = programArgs[0];
  const nodeOk = Boolean(node) && await exists(node, constants.X_OK);
  add('node_binary_exists', nodeOk, node ? `${node}${nodeOk ? '' : ' is missing'}` : 'No Node binary recorded in the LaunchAgent.',
    `${init} (records the Node that runs it)`);

  const current = path.join(stateDir, 'runtime/current');
  add('runtime_current_exists', await exists(current), current, init);
  const bridge = path.join(current, 'src/client.mjs');
  add('bridge_entry_exists', await exists(bridge), bridge, init);

  let status = null;
  if (reachable) {
    let daemonVersion;
    let runtimeVersion;
    try { daemonVersion = (await call('get_version')).version; } catch { /* reported below */ }
    try { runtimeVersion = JSON.parse(await fs.readFile(path.join(current, 'package.json'), 'utf8')).version; } catch { /* reported below */ }
    add('versions_match', Boolean(daemonVersion) && daemonVersion === runtimeVersion,
      `service ${daemonVersion ?? 'unknown'}, installed bridge ${runtimeVersion ?? 'unknown'}`, `Finish capture, then run ${init}`);
    status = await call('get_proxy_status').catch(() => null);
  } else {
    add('versions_match', false, 'Not checked: the service does not answer.', `Start the service first: ${init}`);
  }
  const flag = (name) => { const index = programArgs.indexOf(name); return index >= 0 ? Number(programArgs[index + 1]) : null; };
  const proxyPort = status?.port;
  add('ports', Number.isInteger(proxyPort),
    Number.isInteger(proxyPort) ? `proxy ${proxyPort}, PAC ${flag('--pac-port') ?? PAC_PORT_DEFAULT}, control ${flag('--control-port') ?? CONTROL_PORT_DEFAULT}` : 'Not checked: no proxy status from the service.',
    `Start the service first: ${init}`);

  let registered = 0;
  for (const client of CLIENTS) {
    let entry;
    let registration;
    try {
      registration = await plan({ client, home, stateDir, env });
      entry = await readClientConfig(registration);
    } catch { continue; } // No CLI for this client, or a config this check cannot read.
    if (!entry) continue;
    registered++;
    const entryHome = entry.env?.PROXYFAN_HOME ?? entry.env?.PROXY_MATE_HOME ?? null;
    add('client_state_dir_matches', entryHome === stateDir,
      `${registration.config_path ?? client} uses ${entryHome ?? 'no PROXYFAN_HOME'}; this check uses ${stateDir}`,
      `${CLI} init --client ${client}, or run status with PROXYFAN_HOME=${entryHome ?? '<the entry\'s directory>'}`, { client });
    const missing = [entry.command, entry.args?.[0]].filter(Boolean);
    const gone = [];
    for (const file of missing) if (!await exists(file)) gone.push(file);
    add('client_command_exists', Boolean(entry.command) && !gone.length,
      gone.length ? `Missing: ${gone.join(', ')}` : `${entry.command} ${entry.args?.[0] ?? ''}`.trim(), `${CLI} init --client ${client}`, { client });
  }
  add('client_registered', registered > 0, registered ? `${registered} client${registered === 1 ? '' : 's'} registered.`
    : 'No known client configuration has a proxyfan entry (a manual --client json setup is not checked).', `${CLI} init --client claude`);

  return { ok: checks.every((entry) => entry.ok), checks };
}

function plistProgramArguments(xml) {
  const array = String(xml ?? '').match(/<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/)?.[1] ?? '';
  return [...array.matchAll(/<string>([\s\S]*?)<\/string>/g)].map((match) => match[1]
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
}

async function probeRunningDaemon() {
  const handshake = await readHandshake();
  return Boolean(handshake && await probeDaemon(handshake.controlUrl, handshake.token));
}

async function callRunningDaemon(tool, args = {}) {
  const handshake = await readHandshake();
  if (!handshake) throw new Error('The service is unavailable.');
  return callDaemon({ ...handshake, tool, args });
}
