import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { callDaemon } from '../src/lib/control.mjs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { scaled } from '../scripts/lib/test-timing.mjs';
import { startDaemonWithRetry } from '../scripts/lib/test-daemon.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('real daemon owns one runtime and recovers after SIGKILL and an extended outage', { timeout: scaled(60_000) }, async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'proxy-daemon-lifecycle-'));
  const children = new Set();
  t.after(async () => {
    for (const child of children) if (child.exitCode == null && child.signalCode == null) child.kill('SIGKILL');
    await Promise.all([...children].map((child) => child.finished));
    await fs.rm(directory, { recursive: true, force: true });
  });
  let ports;
  const daemonArgs = () => ['src/server.mjs', '--daemon', '--no-routing',
    '--proxy-port', String(ports[0]), '--pac-port', String(ports[1]), '--control-port', String(ports[2])];
  const start = (environment = {}) => {
    const args = daemonArgs();
    const child = spawn(process.execPath, args, { cwd: root, env: { ...process.env, PROXYFAN_HOME: directory, ...environment }, stdio: ['ignore', 'pipe', 'pipe'] });
    child.errors = '';
    child.stdout.resume();
    child.stderr.on('data', (data) => { child.errors += data; });
    child.finished = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
    children.add(child);
    return child;
  };
  const readyHandshake = async (previousToken) => {
    const handshake = JSON.parse(await fs.readFile(path.join(directory, 'handshake.json'), 'utf8'));
    if (handshake.token === previousToken) return null;
    const status = await callDaemon({ ...handshake, tool: 'get_proxy_status', timeoutMs: scaled(500) });
    return status.running ? handshake : null;
  };
  // Restarts reuse the first daemon's ports, so only they wait without a port retry.
  const ready = async (child, previousToken) => {
    const deadline = Date.now() + scaled(20_000);
    do {
      if (child.exitCode != null || child.signalCode != null) assert.fail(child.errors);
      try { const handshake = await readyHandshake(previousToken); if (handshake) return handshake; } catch { /* startup/recovery in progress */ }
      await delay(50);
    } while (Date.now() < deadline);
    assert.fail(`Daemon readiness deadline exceeded: ${child.errors}`);
  };
  // A first daemon that loses a reserved port to another process is restarted on fresh ports.
  const { child: first, ready: initial } = await startDaemonWithRetry({
    spawnDaemon: (reserved) => { ports = reserved; return start(); },
    isReady: () => readyHandshake(),
  });
  const defaultStatus = await callDaemon({ ...initial, tool: 'get_proxy_status' });
  assert.equal(defaultStatus.simulator_watcher, 'stopped');
  assert.equal(defaultStatus.connection_attempt_timeout_ms, 2000);
  assert.equal(defaultStatus.routing_active, false);
  await callDaemon({ ...initial, tool: 'stop_proxy' });
  await callDaemon({ ...initial, tool: 'create_capture_session', args: { session_id: 'persistent-active', activate: true } });
  await assert.rejects(callDaemon({ ...initial, tool: 'start_app_capture', args: {
    udid: 'not-needed-before-port-check', bundle_id: 'com.example.demo', port: ports[0],
  } }), { code: 'APP_PROXY_PORT_CONFLICT' });
  await callDaemon({ ...initial, tool: 'start_proxy', args: { port: ports[0], auto_setup: false } });
  const clients = [];
  t.after(async () => { await Promise.all(clients.map((client) => client.close())); });
  for (let index = 0; index < 2; index++) {
    const client = new Client({ name: `shared-${index}`, version: '1' });
    clients.push(client);
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: ['src/server.mjs', '--require-daemon'], cwd: root,
      env: { ...process.env, PROXYFAN_HOME: directory }, stderr: 'pipe' }));
    const result = await client.callTool({ name: 'get_proxy_status', arguments: {} });
    assert.equal(result.structuredContent.data.daemon_pid, first.pid);
  }
  await clients[0].close();
  assert.equal((await clients[1].callTool({ name: 'get_proxy_status', arguments: {} })).structuredContent.data.running, true);
  const concurrent = start();
  const denied = await concurrent.finished;
  assert.notEqual(denied.code, 0);
  assert.match(concurrent.errors, /owns (?:this state directory|the recorded state)/);
  assert.equal((await callDaemon({ ...initial, tool: 'get_proxy_status' })).running, true);
  const lease = await callDaemon({ ...initial, tool: 'acquire_capture_lease', args: { task_id: 'survive-restart' } });
  first.kill('SIGTERM');
  assert.deepEqual(await first.finished, { code: 0, signal: null });
  await assert.rejects(fs.access(path.join(directory, 'handshake.json')), { code: 'ENOENT' });
  const second = start({ PROXYFAN_CONNECT_ATTEMPT_TIMEOUT_MS: '1250' });
  const restarted = await ready(second, initial.token);
  assert.equal((await callDaemon({ ...restarted, tool: 'get_proxy_status' })).connection_attempt_timeout_ms, 1250);
  const restoredStatus = await callDaemon({ ...restarted, tool: 'get_proxy_status' });
  assert.equal(restoredStatus.active_session_id, 'persistent-active');
  // Global controls no longer reveal or require another task's resource lease.
  assert.equal(restoredStatus.capture_lease.task_id, null);
  assert.equal((await callDaemon({ ...restarted, tool: 'toggle_recording', args: { enabled: true } })).recording, true);
  assert.equal((await callDaemon({ ...restarted, tool: 'acquire_capture_lease', args: { task_id: 'survive-restart', capture_lease_id: lease.capture_lease_id } })).status, 'renewed');
  second.kill('SIGKILL');
  await second.finished;
  // Let the documented readiness budget expire before recovery. The bridge
  // must return an actionable outage and remain usable without reconnecting.
  const outage = await clients[1].callTool({ name: 'get_proxy_status', arguments: {} });
  assert.equal(outage.isError, true);
  assert.equal(outage.structuredContent.error.code, 'DAEMON_UNAVAILABLE');
  assert.equal(outage.structuredContent.error.retryable, true);
  assert.ok(outage.structuredContent.error.recovery.length > 0);
  assert.ok((await clients[1].listTools()).tools.length > 0);
  const recovered = start();
  const finalHandshake = await ready(recovered, restarted.token);
  assert.notEqual(finalHandshake.token, restarted.token);
  const crashLease = await callDaemon({ ...finalHandshake, tool: 'acquire_capture_lease', args: { task_id: 'survive-restart' } });
  assert.equal(crashLease.status, 'renewed');
  assert.equal(crashLease.capture_lease_id, lease.capture_lease_id);
  const resumed = await clients[1].callTool({ name: 'get_proxy_status', arguments: {} });
  assert.equal(resumed.isError, undefined, JSON.stringify(resumed.content));
  assert.equal(resumed.structuredContent.data.daemon_pid, recovered.pid);
  const persisted = JSON.parse(await fs.readFile(path.join(directory, 'state.json'), 'utf8'));
  assert.equal(persisted.pid, recovered.pid);
  assert.ok(!persisted.routing_active);
  recovered.kill('SIGTERM');
  assert.deepEqual(await recovered.finished, { code: 0, signal: null });
});
