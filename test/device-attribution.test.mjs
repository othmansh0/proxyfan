import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { ProxyEngine } from '../src/lib/proxy.mjs';
import { makeTools } from '../src/lib/tools.mjs';
import { PacServer } from '../src/lib/pac.mjs';
import { createDeviceResolver } from '../src/lib/app-identity.mjs';

const UDID = 'AAAAAAAA-1111-2222-3333-444444444444';

test('the first HTTPS request in a CONNECT tunnel keeps the Simulator device of its connection', async t => {
  let clientPort = null;
  const lookups = [];
  const resolver = createDeviceResolver({ execute: async (file, args) => {
    if (file === '/usr/sbin/lsof') {
      await new Promise(resolve => setTimeout(resolve, 50));
      const port = args.find(arg => arg.startsWith('-iTCP:')).slice(6);
      return { stdout: `p4242\nn127.0.0.1:${clientPort}->127.0.0.1:${port}\n` };
    }
    lookups.push(args);
    return { stdout: `/Users/x/Library/Developer/CoreSimulator/Devices/${UDID}/data/Containers/Bundle/Application/X/App.app/App\n` };
  } });
  const engine = new ProxyEngine({ deviceResolver: resolver });
  await engine.start({ port: 0 });
  t.after(() => engine.stop({ graceMs: 0 }));
  const tools = makeTools({ engine, pacServer: new PacServer() });
  await tools.create_map_local({ rule_id: 'tls-fixture', url: 'https://tls.test/*', body: 'ok', content_type: 'text/plain' });

  const raw = net.connect(engine.port, '127.0.0.1');
  await new Promise(resolve => raw.once('connect', resolve));
  clientPort = raw.localPort;
  raw.write('CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test:443\r\n\r\n');
  await new Promise(resolve => raw.once('data', resolve));
  await new Promise(resolve => setTimeout(resolve, 200));
  const secure = tls.connect({ socket: raw, servername: 'tls.test', rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] });
  t.after(() => secure.destroy());
  await new Promise(resolve => secure.once('secureConnect', resolve));
  secure.write('GET /first HTTP/1.1\r\nHost: tls.test\r\n\r\n');
  await new Promise(resolve => secure.once('data', resolve));
  await new Promise(resolve => setTimeout(resolve, 100));
  await Promise.all(engine.captureWork.values());

  const flows = [...engine.flows.values()];
  assert.equal(flows.length, 1);
  assert.equal(flows[0].device_udid, UDID, 'the first request is attributed to the Simulator');
  assert.equal(lookups.length, 1, 'one owner lookup per tunnel, not one per wrapped socket');
});
