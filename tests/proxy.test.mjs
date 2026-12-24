import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';
import { isPublicAddress } from '../scripts/lib/address.mjs';
import { createProxy } from '../scripts/lib/proxy.mjs';
import { PUBLIC, createWorld, ok, send } from './helpers.mjs';

/** Sends one raw request to the proxy and returns everything that comes back. */
async function raw(port, text) {
  const socket = net.connect(port, '127.0.0.1');
  let reply = '';
  socket.setEncoding('latin1');
  socket.on('error', () => {});
  socket.on('data', (chunk) => {
    reply += chunk;
    if (/ 200 Connection Established/.test(reply)) socket.destroy();
  });
  socket.write(text);
  await once(socket, 'close');
  return reply;
}
const get = (port, url) => raw(port, `GET ${url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`);
const tunnel = (port, authority) => raw(port, `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);

async function setup(t, sites, options = {}) {
  const world = await createWorld(sites, options);
  const aborts = [];
  const proxy = await createProxy({ resolve: world.resolve, connect: world.connect, onAbort: (code) => aborts.push(code), connectTimeoutMs: 2000 });
  t.after(async () => { await proxy.close(); await world.close(); });
  return { world, proxy, aborts };
}

const hello = (_request, response) => send(response, 'hello');

test('forwards to the checked address', async (t) => {
  const { world, proxy } = await setup(t, { 'demo-shop.example': hello });
  assert.match(await get(proxy.port, 'http://demo-shop.example/'), /200 OK[\s\S]*hello/);
  assert.match(await tunnel(proxy.port, 'demo-shop.example:443'), /200 Connection Established/);
  assert.deepEqual(world.connections, [{ address: PUBLIC, port: 80 }, { address: PUBLIC, port: 443 }]);
  assert.deepEqual([...proxy.contacted], ['demo-shop.example']);
});

test('refuses private, literal, loopback and mixed answers', async (t) => {
  const { world, proxy } = await setup(t, { 'demo-shop.example': hello }, {
    resolve: {
      'intranet.example': ok('10.0.0.5'),
      'mixed.example': ok(PUBLIC, '192.168.1.1'),
      'mapped.example': ok('::ffff:127.0.0.1'),
      'zero.example': ok('0.0.0.0'),
      localhost: ok(),
    },
  });
  const hosts = ['intranet.example', 'mixed.example', 'mapped.example', 'zero.example', 'localhost', 'x.localhost', '127.0.0.1', '10.0.0.1', '[::1]', '2130706433', '0x7f.1', '169.254.169.254'];
  for (const host of hosts) {
    assert.match(await tunnel(proxy.port, `${host}:443`), /502/, host);
    assert.equal(await get(proxy.port, `http://${host}/`), '', host);
  }
  assert.equal(world.connections.length, 0);
  assert.equal(world.canary.connections, 0);
  assert.ok([...proxy.blocked.values()].every((reason) => reason === 'private_address'));
  assert.equal(proxy.blocked.get('127.0.0.1'), 'private_address');
});

test('allows only ports 80 and 443', async (t) => {
  const { world, proxy } = await setup(t, { 'demo-shop.example': hello });
  for (const port of [22, 25, 8080, 8443, 0]) assert.match(await tunnel(proxy.port, `demo-shop.example:${port}`), /502/);
  assert.equal(await get(proxy.port, 'http://demo-shop.example:8080/'), '');
  assert.equal(proxy.blocked.get('demo-shop.example'), 'port');
  assert.equal(world.connections.length, 0);
});

test('a rebinding resolver cannot move a connection to a private address', async (t) => {
  let calls = 0;
  const { world, proxy } = await setup(t, { 'demo-shop.example': hello }, {
    resolve: { 'demo-shop.example': () => (++calls === 1 ? ok() : ok('127.0.0.1')) },
  });
  assert.match(await get(proxy.port, 'http://demo-shop.example/'), /hello/);
  assert.equal(calls, 1, 'one lookup per connection');
  assert.equal(await get(proxy.port, 'http://demo-shop.example/'), '');
  assert.ok(world.connections.length === 1 && world.connections.every((c) => isPublicAddress(c.address)));
  assert.equal(world.canary.connections, 0);
});

test('flagged and unknown hosts are recorded; an unavailable resolver aborts', async (t) => {
  const { world, proxy, aborts } = await setup(t, { 'demo-shop.example': hello }, {
    resolve: { 'bad.example': { status: 'flagged' }, 'down.example': { status: 'unavailable' } },
  });
  await tunnel(proxy.port, 'bad.example:443');
  await tunnel(proxy.port, 'nothing.example:443');
  assert.equal(proxy.blocked.get('bad.example'), 'flagged');
  assert.equal(proxy.blocked.get('nothing.example'), 'not_found');
  await tunnel(proxy.port, 'down.example:443');
  assert.deepEqual(aborts, ['dns_unavailable']);
  // Nothing is contacted after the abort.
  assert.match(await tunnel(proxy.port, 'demo-shop.example:443'), /502/);
  assert.equal(world.connections.length, 0);
});

test('forwards WebSocket upgrades and checks their host', async (t) => {
  const upgrade = (_request, socket) => {
    socket.on('error', () => {});
    socket.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  };
  const { world, proxy } = await setup(t, { 'demo-shop.example': hello }, { upgrade, resolve: { 'intranet.example': ok('10.0.0.5') } });
  const request = (host) => `GET http://${host}/ws HTTP/1.1\r\nHost: ${host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`;
  assert.match(await raw(proxy.port, request('demo-shop.example')), /101 Switching/);
  assert.equal(await raw(proxy.port, request('intranet.example')), '');
  assert.equal(world.connections.length, 1);
});

test('survives socket errors and closes every socket', async (t) => {
  const { proxy } = await setup(t, { 'demo-shop.example': hello });
  await raw(proxy.port, 'nonsense\r\n\r\n');
  const idle = net.connect(proxy.port, '127.0.0.1');
  idle.on('error', () => {});
  await once(idle, 'connect');
  const closed = once(idle, 'close');
  await proxy.close();
  await closed;
  await assert.rejects(new Promise((done, fail) => http.get({ port: proxy.port, host: '127.0.0.1' }, done).on('error', fail)));
});
