import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPacText, getAutoProxyState, setAutoProxyOff } from '../src/lib/pac.mjs';

test('PAC routes configured domains and always bypasses loopback', () => {
  const pac = buildPacText(['*.example.com', 'api.test'], '127.0.0.1', 8080);
  assert.match(pac, /shExpMatch\(host, "\*\.example\.com"\)/);
  assert.match(pac, /host === "127\.0\.0\.1"/);
  assert.match(pac, /PROXY 127\.0\.0\.1:8080/);
  assert.match(pac, /return "DIRECT"/);
});

test('PAC string-escapes untrusted domain input', () => {
  const pac = buildPacText(['x\"); return "DIRECT'], '127.0.0.1', 8080);
  assert.match(pac, /x\\"\); return \\"DIRECT/);
});


test('auto-proxy state is parsed from real networksetup output', async () => {
  const parse = stdout => getAutoProxyState('Wi-Fi', async () => ({ stdout }));
  assert.deepEqual(await parse('URL: (null)\nEnabled: No\n'), { enabled: false, url: '' });
  assert.deepEqual(await parse('URL: http://127.0.0.1:8081/proxy.pac\nEnabled: No\n'), { enabled: false, url: 'http://127.0.0.1:8081/proxy.pac' });
  assert.deepEqual(await parse('URL: http://corp.example/proxy.pac\nEnabled: Yes\n'), { enabled: true, url: 'http://corp.example/proxy.pac' });
});

test('setAutoProxyOff writes the URL first and turns the flag off last', async () => {
  const calls = [];
  await setAutoProxyOff('Fake', async (_file, args) => { calls.push(args); return { stdout: '' }; });
  assert.deepEqual(calls, [['-setautoproxyurl', 'Fake', ''], ['-setautoproxystate', 'Fake', 'off']]);
});
