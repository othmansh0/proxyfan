import { promises as fs, constants } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import lockfile from 'proper-lockfile';
import { STATE_DIR, SERVER_NAME } from './config.mjs';
import { stableNodePath } from './launchagent.mjs';

const previousNames = ['proxy-mate', 'proxy-mcp'];
const execute = promisify(execFile);
export const SETUP_CLIENTS = Object.freeze(['claude', 'codex', 'cursor', 'claude-desktop', 'json']);

export async function clientRegistrationPlan({ client = 'claude', home = os.homedir(), stateDir = STATE_DIR,
  nodeBin = process.execPath, env = process.env, stableNode = path.join(stateDir, 'bin/node') } = {}) {
  if (!SETUP_CLIENTS.includes(client)) throw new Error(`Choose --client ${SETUP_CLIENTS.join('|')}.`);
  // A reused pre-rename bridge must still resolve the same custom state directory.
  // The state-directory Node link survives Node version-manager upgrades.
  const command = await fs.access(stableNode).then(() => stableNode, () => stableNodePath(nodeBin));
  const entry = { command, args: [path.join(stateDir, 'runtime/current/src/client.mjs')],
    env: { PROXYFAN_HOME: stateDir, PROXY_MATE_HOME: stateDir } };
  const files = {
    claude: path.join(env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : home, '.claude.json'),
    cursor: path.join(home, '.cursor/mcp.json'),
    'claude-desktop': path.join(home, 'Library/Application Support/Claude/claude_desktop_config.json'),
    codex: path.join(env.CODEX_HOME ? path.resolve(env.CODEX_HOME) : path.join(home, '.codex'), 'config.toml'),
  };
  return { client, config_path: files[client] ?? null, backup_dir: path.join(stateDir, 'setup-backups'), entry,
    ...(client === 'codex' ? { executable: await findExecutable('codex', env),
      arguments: ['mcp', 'add', SERVER_NAME, '--env', `PROXYFAN_HOME=${stateDir}`, '--env', `PROXY_MATE_HOME=${stateDir}`, '--', entry.command, ...entry.args] } : {}) };
}

export async function validateClientRegistration(plan) {
  if (!plan.config_path || plan.client === 'codex') return;
  await readJsonConfig(await resolveConfigPath(plan.config_path));
}

export async function registerClient(plan, { run = execute } = {}) {
  if (plan.client === 'json') return { status: 'manual', config: { mcpServers: { [SERVER_NAME]: plan.entry } } };
  const target = await resolveConfigPath(plan.config_path);
  await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  const release = await lockRegistration(target);
  try {
    const original = await readOptional(target);
    if (plan.client === 'codex') {
      const options = codexOptions(plan);
      const managed = [];
      for (const name of previousNames) {
        if (isManagedLegacyEntry(await codexEntry(plan, name, run, options), plan.entry)) managed.push(name);
      }
      const backup = await backupConfig(plan, original);
      try {
        await run(plan.executable, plan.arguments, options);
        for (const name of managed) await run(plan.executable, ['mcp', 'remove', name], options);
      }
      catch (error) { throw new Error(`Codex registration failed. The service is installed; retry init --client codex. Configuration backup: ${backup ?? 'no previous file'}.${stderrTail(error)}`); }
      return { status: 'registered', config_path: target, backup_path: backup };
    }
    const config = parseJsonConfig(original, target);
    const managed = previousNames.filter((name) => isManagedLegacyEntry(config.mcpServers?.[name], plan.entry));
    if (!managed.length && JSON.stringify(config.mcpServers?.[SERVER_NAME]) === JSON.stringify(plan.entry)) {
      return { status: 'unchanged', config_path: target, backup_path: null };
    }
    const next = { ...config, mcpServers: { ...config.mcpServers, [SERVER_NAME]: plan.entry } };
    for (const name of managed) delete next.mcpServers[name];
    const backup = await backupConfig(plan, original);
    await replaceConfig(target, original, next);
    return { status: 'registered', config_path: target, backup_path: backup };
  } finally { await release(); }
}

// Removes only the bridge entries this state directory installed; a custom
// `proxyfan` entry (another command or bridge path) is kept and reported.
export async function unregisterClient(plan, { run = execute } = {}) {
  if (plan.client === 'json') return { status: 'manual', client: plan.client };
  const target = await resolveConfigPath(plan.config_path);
  const original = await readOptional(target);
  if (original === null) return { status: 'absent', client: plan.client, config_path: target };
  const release = await lockRegistration(target);
  try {
    const removed = [];
    const kept = [];
    const names = [SERVER_NAME, ...previousNames];
    if (plan.client === 'codex') {
      const options = codexOptions(plan);
      for (const name of names) {
        const entry = await codexEntry(plan, name, run, options);
        if (entry) (isManagedLegacyEntry(entry, plan.entry) ? removed : kept).push(name);
      }
      if (!removed.length) return { status: kept.length ? 'kept_custom' : 'not_registered', client: plan.client, config_path: target, removed, kept };
      const backup = await backupConfig(plan, original);
      for (const name of removed) {
        try { await run(plan.executable, ['mcp', 'remove', name], options); }
        catch (error) { throw new Error(`Codex could not remove ${name}. Configuration backup: ${backup}.${stderrTail(error)}`); }
      }
      return { status: 'removed', client: plan.client, config_path: target, removed, kept, backup_path: backup };
    }
    const config = parseJsonConfig(await readOptional(target), target);
    for (const name of names) {
      const entry = config.mcpServers?.[name];
      if (entry) (isManagedLegacyEntry(entry, plan.entry) ? removed : kept).push(name);
    }
    if (!removed.length) return { status: kept.length ? 'kept_custom' : 'not_registered', client: plan.client, config_path: target, removed, kept };
    const next = { ...config, mcpServers: { ...config.mcpServers } };
    for (const name of removed) delete next.mcpServers[name];
    const backup = await backupConfig(plan, original);
    await replaceConfig(target, original, next);
    return { status: 'removed', client: plan.client, config_path: target, removed, kept, backup_path: backup };
  } finally { await release(); }
}

// Read-only: the client's current proxyfan entry, or null when it has none.
export async function readClientEntry(plan, { run = execute } = {}) {
  if (plan.client === 'json') return null;
  if (plan.client === 'codex') return codexEntry(plan, SERVER_NAME, run, codexOptions(plan));
  const config = await readJsonConfig(await resolveConfigPath(plan.config_path));
  return config.mcpServers?.[SERVER_NAME] ?? null;
}

async function lockRegistration(target) {
  try { return await lockfile.lock(`${target}.proxyfan-registration`, { realpath: false, retries: { retries: 5, minTimeout: 200 } }); }
  catch (error) {
    if (error.code === 'ELOCKED') throw Object.assign(new Error('Another init is running.'), { code: 'ELOCKED' });
    throw error;
  }
}

async function replaceConfig(target, original, next) {
  const temporary = `${target}.${randomUUID()}.tmp`;
  try {
    await fs.writeFile(temporary, JSON.stringify(next, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    if (await readOptional(target) !== original) throw new Error('MCP configuration changed during setup. Retry init; no configuration was replaced.');
    await fs.rename(temporary, target);
  } finally { await fs.rm(temporary, { force: true }); }
}

function codexOptions(plan) {
  return { timeout: 30_000, maxBuffer: 1024 * 1024, env: { ...process.env, CODEX_HOME: path.dirname(plan.config_path) } };
}

// Codex CLI wording for a missing server changes between releases: any exit
// failure without JSON output means absent. Spawn errors and timeouts still throw.
async function codexEntry(plan, name, run, options) {
  try {
    const { stdout } = await run(plan.executable, ['mcp', 'get', name, '--json'], options);
    return JSON.parse(stdout).transport ?? null;
  } catch (error) {
    if (typeof error.code !== 'number' || error.code === 0 || isJson(error.stdout)) throw error;
    return null;
  }
}

function isJson(text) {
  try { JSON.parse(text); return true; } catch { return false; }
}

function stderrTail(error) {
  const detail = String(error?.stderr || error?.message || '').trim().slice(0, 300);
  return detail ? ` Codex said: ${detail}` : '';
}

function isManagedLegacyEntry(entry, replacement) {
  // Only retire our own bridge for this state directory, never an unrelated
  // custom server that happens to use the name. The Node command may be an
  // earlier absolute path (version manager, Homebrew) or the stable link.
  return Boolean(entry && typeof entry.command === 'string' && /^node[\d.]*$/.test(path.basename(entry.command))
    && Array.isArray(entry.args) && entry.args.length === 1
    && entry.args[0] === replacement.args[0]);
}

async function readOptional(file) {
  try { return await fs.readFile(file, 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

async function readJsonConfig(file) { return parseJsonConfig(await readOptional(file), file); }

function parseJsonConfig(text, file) {
  let config;
  try { config = text === null ? {} : JSON.parse(text); }
  catch { throw new Error(`Cannot parse ${file}. Fix its JSON or use --client json; setup will not overwrite it.`); }
  if (!config || typeof config !== 'object' || Array.isArray(config)
    || config.mcpServers != null && (typeof config.mcpServers !== 'object' || Array.isArray(config.mcpServers))) {
    throw new Error(`Invalid MCP configuration in ${file}. Use --client json for a manual configuration.`);
  }
  return config;
}

async function resolveConfigPath(file) {
  let stat;
  try {
    stat = await fs.lstat(file);
  } catch (error) { if (error.code === 'ENOENT') return file; throw error; }
  if (stat.isSymbolicLink()) return fs.realpath(file);
  if (!stat.isFile()) throw new Error(`MCP configuration is not a regular file: ${file}`);
  return file;
}

async function backupConfig(plan, text) {
  if (text === null) return null;
  await fs.mkdir(plan.backup_dir, { recursive: true, mode: 0o700 });
  await fs.chmod(plan.backup_dir, 0o700);
  const backup = path.join(plan.backup_dir, `${plan.client}-${randomUUID()}.bak`);
  await fs.writeFile(backup, text, { mode: 0o600, flag: 'wx' });
  return backup;
}

async function findExecutable(name, env) {
  for (const directory of (env.PATH ?? '').split(path.delimiter).filter(Boolean)) {
    const file = path.resolve(directory, name);
    try { await fs.access(file, constants.X_OK); return file; } catch { /* next directory */ }
  }
  throw new Error(`Install the ${name} CLI first, or use --client json to print the MCP configuration.`);
}
