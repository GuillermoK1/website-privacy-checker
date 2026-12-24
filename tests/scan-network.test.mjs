import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { PUBLIC, blockedReason, createUdpCanary, ids, ok, page, send, simple, summary, useWorld } from './helpers.mjs';

test('a redirect to a private address is refused', async (t) => {
  for (const location of ['http://intranet.example/', 'http://127.0.0.1/', 'http://localhost/admin', 'http://[::1]/', 'http://169.254.169.254/latest']) {
    const shop = await useWorld(t, {
      'demo-shop.example': (_request, response) => send(response, '', { location }, 302),
    }, { resolve: { 'intranet.example': ok('10.0.0.5') } });
    const result = await shop.scan('demo-shop.example');
    assert.equal(result.status, 'refused', `${location}: ${result.reason}`);
    assert.equal(result.reason, 'private_address', location);
    assert.deepEqual(result.findings, []);
    assert.equal(shop.canary.connections, 0, location);
  }
});

test('subresources, frames, workers and WebSockets cannot reach private addresses', async (t) => {
  const canary = net.createServer();
  let direct = 0;
  canary.on('connection', (socket) => { direct += 1; socket.destroy(); });
  await new Promise((done) => canary.listen(0, '127.0.0.1', done));
  t.after(() => canary.close());
  const port = canary.address().port;
  const targets = ['intranet.example', '127.0.0.1', 'localhost', `127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
  const shop = await useWorld(t, {
    'demo-shop.example': simple(targets.map((target) => `
      <img src="http://${target}/i.png"><img src="https://${target}/s.png"><iframe src="http://${target}/f"></iframe>
      <script>try { new WebSocket('ws://${target}/w'); new WebSocket('wss://${target}/w'); } catch {} fetch('http://${target}/x', {mode: 'no-cors'}).catch(() => {});</script>`).join('')),
  }, { resolve: { 'intranet.example': ok('10.0.0.5') } });
  const result = await shop.scan('demo-shop.example');
  assert.notEqual(result.status, 'failed', result.reason);
  assert.equal(shop.canary.connections, 0);
  assert.equal(direct, 0, 'the browser connected to loopback without the proxy');
  assert.equal(blockedReason(result, 'intranet.example'), 'private_address');
  assert.ok(shop.connections.every((c) => c.address === PUBLIC));
});

test('WebRTC sends no UDP around the proxy', async (t) => {
  const udp = await createUdpCanary();
  const tcp = net.createServer();
  let turn = 0;
  tcp.on('connection', (socket) => { turn += 1; socket.destroy(); });
  await new Promise((done) => tcp.listen(0, '127.0.0.1', done));
  t.after(async () => { await udp.close(); tcp.close(); });
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`<script>
      const pc = new RTCPeerConnection({ iceServers: [
        { urls: 'stun:127.0.0.1:${udp.port}' },
        { urls: 'turn:127.0.0.1:${udp.port}?transport=udp', username: 'u', credential: 'c' },
        { urls: 'turn:127.0.0.1:${tcp.address().port}?transport=tcp', username: 'u', credential: 'c' },
      ] });
      pc.createDataChannel('x');
      pc.createOffer().then((offer) => pc.setLocalDescription(offer));
    </script>`),
  });
  const result = await shop.scan('demo-shop.example', { limits: { quiet: 3000, settle: 4000 } });
  assert.equal(result.status, 'complete', result.reason);
  assert.equal(udp.packets, 0);
  assert.equal(turn, 0);
});

test('a flagged homepage is refused', async (t) => {
  const shop = await useWorld(t, {}, { resolve: { 'demo-shop.example': { status: 'flagged' } } });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'refused');
  assert.equal(result.reason, 'flagged');
  assert.equal(shop.connections.length, 0);
});

test('a flagged subresource is reported as fix', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple('<script src="http://bad.example/m.js"></script>') }, { resolve: { 'bad.example': { status: 'flagged' } } });
  const result = await shop.scan('demo-shop.example');
  const finding = result.findings.find((f) => f.id === 'third_parties.flagged');
  assert.deepEqual([finding?.label, finding?.items], ['fix', ['bad.example']]);
  assert.ok(!ids(result).includes('third_parties.none'));
});

test('an unavailable resolver stops the scan', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple('<img src="http://down.example/a.png">') }, { resolve: { 'down.example': { status: 'unavailable' } } });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'failed');
  assert.equal(result.reason, 'dns_unavailable');
  assert.deepEqual(result.findings, []);
});

test('non-standard ports are refused', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple('<img src="http://cdn.unknown-widget.example:8080/a.png">'), 'cdn.unknown-widget.example': simple('') });
  const result = await shop.scan('demo-shop.example');
  assert.equal(blockedReason(result, 'cdn.unknown-widget.example'), 'port');
  assert.ok(shop.connections.every((c) => c.port === 80));

  const redirect = await useWorld(t, { 'demo-shop.example': (_q, response) => send(response, '', { location: 'http://demo-shop.example:8080/' }, 302) });
  const refused = await redirect.scan('demo-shop.example');
  assert.deepEqual([refused.status, refused.reason], ['refused', 'port']);
});

test('a bad certificate is an HTTPS result and the other checks are not run', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': (_q, response, { secure }) => (secure ? send(response, page('secret')) : send(response, '', { location: 'https://demo-shop.example/' }, 301)) });
  const result = await shop.scan('demo-shop.example', { trustFixture: false });
  assert.deepEqual([result.status, result.reason], ['incomplete', 'invalid_certificate']);
  assert.deepEqual(summary(result), [{ id: 'https.invalid_certificate', label: 'fix', items: [] }]);
  assert.deepEqual(result.notChecked, ['cookies', 'third_parties', 'headers']);
});

test('with port 80 closed the scan uses HTTPS', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple('<p>secure</p>') }, { port80: false });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
  assert.ok(ids(result).includes('https.ok'));
});
