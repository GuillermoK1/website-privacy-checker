import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import https from 'node:https';
import test from 'node:test';
import { listen, testCertificate } from './helpers.mjs';

// Runs in a child process. The resolver keeps its own request options; only the
// function that sends the request is swapped, so it reaches a local server.
const CHILD = `
  import https from 'node:https';
  const { createResolver } = await import(process.argv[1]);
  const [port, weakened] = [process.argv[2], process.argv[3] === 'weakened'];
  const httpsGet = (url, options, callback) => https.get(
    url.replace('https://security.cloudflare-dns.com/', 'https://127.0.0.1:' + port + '/'),
    // Removed, not set to undefined, which would still override the variable.
    weakened ? Object.fromEntries(Object.entries(options).filter(([name]) => name !== 'rejectUnauthorized')) : options,
    callback,
  );
  console.log(JSON.stringify(await createResolver({ httpsGet })('a.com')));
`;

async function resolveInChild(port, mode) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', CHILD, new URL('../scripts/lib/resolver.mjs', import.meta.url).href, String(port), mode], {
    env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' },
  });
  let output = '';
  child.stdout.on('data', (chunk) => { output += chunk; });
  await once(child, 'close');
  return JSON.parse(output);
}

test('NODE_TLS_REJECT_UNAUTHORIZED=0 does not make the DNS lookup accept a bad certificate', async (t) => {
  const { key, cert } = await testCertificate();
  let requests = 0;
  const server = https.createServer({ key, cert }, (_request, response) => {
    requests += 1;
    response.end(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
  });
  server.on('tlsClientError', () => {});
  const port = await listen(server);
  t.after(() => { server.closeAllConnections(); server.close(); });

  assert.deepEqual(await resolveInChild(port, 'as-shipped'), { status: 'unavailable' });
  assert.equal(requests, 0);
  // Control: without the resolver's own setting the variable would take effect.
  assert.equal((await resolveInChild(port, 'weakened')).status, 'ok');
});
