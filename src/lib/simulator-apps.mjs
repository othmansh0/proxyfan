import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { promises as fs } from 'node:fs';
import { listSimulators } from './sim.mjs';

const execute = promisify(execFile);

async function appContext(udid) {
  const listed = await listSimulators({ scope: 'booted', device_ids: [udid] });
  const device = listed.simulators.find((item) => item.udid === udid);
  if (!listed.preflight.ok || !device) throw Object.assign(new Error('Boot the selected Simulator before choosing an app.'), {
    code: 'SIMULATOR_NOT_BOOTED', recovery: ['Boot the selected Simulator and retry.'],
  });
  return { device, developerDir: listed.preflight.developer_dir };
}

function parsePlist(value) {
  try { return Promise.resolve(JSON.parse(value)); } catch {}
  return new Promise((resolve, reject) => {
    const child = execFile('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '-'],
      { timeout: 5000, maxBuffer: 4 * 1024 * 1024 }, (error, stdout) => {
        if (error) reject(error);
        else { try { resolve(JSON.parse(stdout)); } catch (failure) { reject(failure); } }
      });
    child.stdin.on('error', () => {});
    child.stdin.end(value);
  });
}

export async function listSimulatorApplications({ udid }) {
  const { device, developerDir } = await appContext(udid);
  const { stdout } = await execute('/usr/bin/xcrun', ['simctl', 'listapps', udid], {
    env: { ...process.env, DEVELOPER_DIR: developerDir }, timeout: 30_000, maxBuffer: 4 * 1024 * 1024,
  });
  const apps = await parsePlist(stdout);
  return { device, applications: Object.entries(apps).map(([bundle_id, app]) => ({
    bundle_id, name: app.CFBundleDisplayName ?? app.CFBundleName ?? bundle_id, kind: app.ApplicationType ?? 'Unknown',
  })).sort((a, b) => a.name.localeCompare(b.name)) };
}

export async function resolveSimulatorApplication({ udid, bundle_id }) {
  const { device, developerDir } = await appContext(udid);
  const appPath = await refreshSimulatorApplicationPath({ device, developerDir, bundle_id });
  return { device, developerDir, appPath, bundle_id };
}

export async function refreshSimulatorApplicationPath({ device, developerDir, bundle_id }) {
  const { stdout } = await execute('/usr/bin/xcrun', ['simctl', 'get_app_container', device.udid, bundle_id, 'app'], {
    env: { ...process.env, DEVELOPER_DIR: developerDir }, timeout: 15_000, maxBuffer: 64 * 1024,
  });
  const appPath = await fs.realpath(stdout.trim());
  if (!appPath.endsWith('.app')) throw Object.assign(new Error('The selected application bundle could not be identified.'), { code: 'APP_NOT_FOUND' });
  return appPath;
}

export function launchctlHasApp(stdout, pid, bundle_id) {
  return stdout.split('\n').some((line) => {
    const fields = line.trim().split(/\s+/);
    const label = fields[2]?.split('[')[0];
    return Number(fields[0]) === pid && label === `UIKitApplication:${bundle_id}`;
  });
}

// One `launchctl list` per Simulator (per runner) at a time. A listing that was
// already running when a check arrived may predate that pid: it can answer
// "yes", but a "no" needs a listing that started later, shared by such checks.
const listingSlots = new WeakMap();
function launchctlListing(run, key, list) {
  let slots = listingSlots.get(run);
  if (!slots) listingSlots.set(run, slots = new Map());
  const running = slots.get(key);
  if (running) return { output: running, fresh: false };
  const output = list();
  slots.set(key, output);
  const settle = () => { if (slots.get(key) === output) slots.delete(key); };
  output.then(settle, settle);
  return { output, fresh: true };
}

export function simulatorProcessVerifier({ device, bundle_id, developerDir }, { execute: run = execute } = {}) {
  const list = () => run('/usr/bin/xcrun', ['simctl', 'spawn', device.udid, 'launchctl', 'list'], {
    // Only reinstall candidates reach this check; `simctl spawn` can take
    // several seconds on a loaded Mac, so a short deadline dropped capture.
    env: { ...process.env, DEVELOPER_DIR: developerDir }, timeout: 15_000, maxBuffer: 1024 * 1024,
  }).then(({ stdout }) => stdout);
  return async (pid) => {
    const key = `${device.udid}\0${developerDir}`;
    const { output, fresh } = launchctlListing(run, key, list);
    if (launchctlHasApp(await output, pid, bundle_id)) return true;
    // Any listing running now began after `output` ended, so after this check.
    return fresh ? false : launchctlHasApp(await launchctlListing(run, key, list).output, pid, bundle_id);
  };
}
