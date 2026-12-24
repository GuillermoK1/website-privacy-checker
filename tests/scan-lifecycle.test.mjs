import assert from 'node:assert/strict';
import { existsSync, readdirSync } from 'node:fs';
import net from 'node:net';
import { homedir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ids, ok, page, send, simple, useWorld } from './helpers.mjs';

test('a download writes nothing', async (t) => {
  const name = `privacy-scan-download-${process.pid}-${Date.now()}.bin`;
  const found = [];
  const look = (dir) => {
    if (existsSync(dir)) found.push(...readdirSync(dir, { recursive: true }).filter((file) => String(file).includes(name)));
  };
  const attachment = (_request, response) => send(response, 'payload', { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${name}"` });
  const shop = await useWorld(t, {
    'demo-shop.example': (request, response) => (request.url === '/file' ? attachment(request, response)
      : send(response, page(`<a id="a" href="/file" download="${name}">x</a><iframe src="/file"></iframe><script>document.getElementById('a').click()</script>`))),
  });
  await shop.scan('demo-shop.example', { hooks: { beforeCleanup: ({ profileDir }) => look(profileDir) } });
  look(path.join(homedir(), 'Downloads'));
  look(process.cwd());

  const direct = await useWorld(t, { 'demo-shop.example': attachment });
  const result = await direct.scan('demo-shop.example', { hooks: { beforeCleanup: ({ profileDir }) => look(profileDir) } });
  look(path.join(homedir(), 'Downloads'));
  assert.equal(result.status, 'failed', result.reason);
  assert.deepEqual(found, []);
});

test('dialogs and popups do not hang the scan', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`<script>window.open('/popup'); alert('a'); confirm('b'); prompt('c'); addEventListener('beforeunload', (e) => e.preventDefault()); window.open('/popup2');</script>
      <a id="a" href="/popup3" target="_blank">x</a><script>document.getElementById('a').click();</script>`),
  });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
});

const refusesConnections = (port) => new Promise((done) => {
  const socket = net.connect(port, '127.0.0.1');
  socket.on('connect', () => { socket.destroy(); done(false); });
  socket.on('error', () => done(true));
});

test('launch is locked down, and everything is gone after success and failure', async (t) => {
  process.env.PUPPETEER_DANGEROUS_NO_SANDBOX = 'true';
  t.after(() => { delete process.env.PUPPETEER_DANGEROUS_NO_SANDBOX; });
  const cases = [
    { sites: { 'demo-shop.example': simple('ok') }, options: {}, status: 'complete' },
    { sites: {}, options: {}, status: 'refused' },
    { sites: { 'demo-shop.example': simple('<img src="http://down.example/">') }, options: { resolve: { 'down.example': { status: 'unavailable' } } }, status: 'failed' },
  ];
  for (const { sites, options, status } of cases) {
    const shop = await useWorld(t, sites, options);
    let info;
    let args;
    const result = await shop.scan('demo-shop.example', { hooks: { onLaunch: (launched) => { info = launched; args = [...launched.browserProcess.spawnargs]; } } });
    assert.equal(result.status, status, result.reason);
    assert.ok(!args.some((a) => a.startsWith('--no-sandbox') || a.startsWith('--remote-debugging-port') || a === '--ignore-certificate-errors'));
    assert.ok(args.includes('--remote-debugging-pipe'));
    assert.ok(args.includes('--proxy-bypass-list=<-loopback>'));
    const disabled = args.filter((a) => a.startsWith('--disable-features='));
    assert.equal(disabled.length, 1);
    assert.match(disabled[0], /Translate.*HttpsUpgrades/);
    assert.ok(info.browserProcess.exitCode !== null || info.browserProcess.signalCode !== null, 'browser still running');
    assert.equal(await refusesConnections(info.proxyPort), true, 'proxy still listening');
    assert.equal(existsSync(info.profileDir), false, 'profile folder left behind');
  }
});

test('an interrupted scan stops and cleans up', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': () => {} });
  const controller = new AbortController();
  let info;
  const result = await shop.scan('demo-shop.example', {
    hooks: { signal: controller.signal, onLaunch: (launched) => { info = launched; setTimeout(() => controller.abort(), 500); } },
  });
  assert.deepEqual([result.status, result.reason], ['failed', 'interrupted']);
  assert.equal(existsSync(info.profileDir), false);
});

test('a page that never finishes loading is incomplete', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': (request, response) => { if (request.url === '/') send(response, page('<img src="/never">')); } });
  const result = await shop.scan('demo-shop.example', { limits: { total: 4000 } });
  assert.deepEqual([result.status, result.reason], ['incomplete', 'timeout']);
  assert.ok(!ids(result).some((id) => id.endsWith('.none')));
});

test('a page that stays busy after load is complete', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple('<script>setInterval(() => fetch("/poll"), 100)</script>') });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
});
