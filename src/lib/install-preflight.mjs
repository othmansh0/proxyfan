// First-run checks for init/install. Pure and injectable: never writes, never
// stops anything. Problems block the install; warnings are only reported.

import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { PROXY_PORT_DEFAULT, PAC_PORT_DEFAULT, CONTROL_PORT_DEFAULT } from './config.mjs';
import { stableNodePath } from './launchagent.mjs';
import { scanPorts } from './doctor.mjs';

const CLI = 'npx --yes proxyfan@latest';
export const DEFAULT_PORTS = Object.freeze({ proxy: PROXY_PORT_DEFAULT, pac: PAC_PORT_DEFAULT, control: CONTROL_PORT_DEFAULT });
const PORT_FLAGS = { proxy: '--proxy-port', pac: '--pac-port', control: '--control-port' };
// Paths that name one installed Node version; removing it breaks the service.
const VERSIONED = [['.nvm/', 'nvm'], ['.local/share/fnm/', 'fnm'], ['.fnm/', 'fnm'], ['.volta/tools/image/', 'Volta'],
  ['.asdf/installs/', 'asdf'], ['.local/share/mise/installs/', 'mise']];

// Mirror the daemon's own bind (proxy.mjs assertProxyPortAvailable): loopback
// IPv4, then IPv6 when the host has it.
export async function probePort(port) {
  for (const host of ['127.0.0.1', '::1']) {
    const server = net.createServer();
    try {
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
    } catch (error) {
      if (host === '::1' && ['EADDRNOTAVAIL', 'EAFNOSUPPORT'].includes(error.code)) continue;
      return { busy: true, error_code: error.code };
    } finally {
      if (server.listening) await new Promise((resolve) => server.close(resolve));
    }
  }
  return { busy: false };
}

// Same order as the session store: built-in node:sqlite, then better-sqlite3.
async function loadSqliteDriver() {
  try {
    const { DatabaseSync } = await import('node:sqlite');
    new DatabaseSync(':memory:').close();
    return;
  } catch { /* fall back like openSqlite */ }
  const imported = await import('better-sqlite3');
  const db = new (imported.default ?? imported)(':memory:');
  try { db.prepare('SELECT 1').get(); } finally { db.close(); }
}

function nodeManager(file, home) {
  for (const [prefix, manager] of VERSIONED) if (file.startsWith(path.join(home, prefix))) return manager;
  return file.startsWith('/opt/homebrew/Cellar/') || file.startsWith('/usr/local/Cellar/') ? 'Homebrew' : null;
}

function ownedPorts(existing) {
  if (!existing) return new Set();
  const status = existing.status ?? {};
  const ready = (status.recent_runtime_events ?? []).findLast((event) => event?.event === 'ready') ?? {};
  return new Set([status.port, existing.control_port, ready.proxy_port, ready.pac_port, ready.control_port]
    .filter((port) => Number.isInteger(port) && port > 0));
}

export async function installPreflight({
  nodeBin = process.execPath, nodeVersion = process.versions.node, ports = DEFAULT_PORTS, existing = null,
  probePort: probe = probePort, scan = scanPorts, stable = stableNodePath, home = os.homedir(), loadSqlite = loadSqliteDriver,
} = {}) {
  const problems = [];
  const warnings = [];
  const nodePath = await stable(nodeBin).catch(() => nodeBin);
  const manager = nodeManager(nodePath, home);
  if (Number(String(nodeVersion).split('.')[0]) < 22) {
    problems.push({ code: 'NODE_TOO_OLD',
      message: `ProxyFan needs Node 22 or newer; this is Node ${nodeVersion} at ${nodePath}.`,
      fix: 'Install Node 22 or newer and run the same command again.' });
  }
  try { await loadSqlite(); } catch (error) {
    problems.push({ code: 'SQLITE_DRIVER_UNLOADABLE',
      message: `The capture database driver does not load on Node ${nodeVersion} (${error?.message ?? error}).`,
      fix: 'Use Node 22 or newer with node:sqlite, then run the same command again.' });
  }
  if (manager) {
    warnings.push({ code: 'NODE_PATH_VERSIONED', manager,
      message: `The service will run Node ${nodeVersion} from ${nodePath}.`,
      fix: `This Node belongs to ${manager}. If you remove this version, run ${CLI} init --upgrade again.` });
  }
  const owned = ownedPorts(existing);
  for (const [role, port] of Object.entries(ports ?? {})) {
    if (!Number.isInteger(port) || port <= 0 || owned.has(port)) continue;
    if (!(await probe(port)).busy) continue;
    const owner = (await scan([port]).catch(() => [])).find((entry) => entry.port === port);
    const flag = PORT_FLAGS[role] ?? '--proxy-port';
    const alternative = port + 10000 <= 65535 ? port + 10000 : port - 10000;
    problems.push({ code: 'PORT_BUSY', port, role,
      message: owner ? `Port ${port} is used by ${owner.comm ?? 'another process'} (pid ${owner.pid}).` : `Port ${port} is in use.`,
      fix: `Stop it, or run: ${CLI} init ${flag} ${alternative}` });
  }
  return { ok: problems.length === 0, problems, warnings, node: { path: nodePath, version: String(nodeVersion), manager } };
}
