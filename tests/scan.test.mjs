import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { SECRET_COOKIE, SECRET_QUERY, demoSites } from './demo-shop.mjs';
import { PUBLIC, blockedReason, ids, ok, page, send, simple, summary, useWorld } from './helpers.mjs';

test('demo shop gives exactly the expected findings and leaks no values', async (t) => {
  const shop = await useWorld(t, demoSites);
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
  assert.equal(result.finalHost, 'demo-shop.example');
  assert.deepEqual(summary(result), [
    { id: 'cookies.tracker.google-ads', label: 'fix', items: ['IDE (ad.doubleclick.net)'] },
    { id: 'cookies.tracker.google-analytics', label: 'fix', items: ['_ga (demo-shop.example)'] },
    { id: 'cookies.unknown', label: 'review', items: ['shopsession (demo-shop.example)'] },
    { id: 'third_parties.tracker.google-ads', label: 'fix', items: ['ad.doubleclick.net'] },
    { id: 'third_parties.tracker.google-analytics', label: 'fix', items: ['www.google-analytics.com'] },
    { id: 'third_parties.unknown', label: 'review', items: ['cdn.unknown-widget.example'] },
    { id: 'https.no_redirect', label: 'fix', items: [] },
    { id: 'headers.hsts', label: 'review', items: [] },
    { id: 'headers.csp', label: 'review', items: [] },
    { id: 'headers.nosniff', label: 'review', items: [] },
    { id: 'headers.referrer_policy', label: 'review', items: [] },
    { id: 'headers.frame_protection', label: 'review', items: [] },
  ]);
  assert.ok(result.findings.filter((f) => f.check === 'headers').every((f) => f.sample));
  const text = JSON.stringify(result);
  assert.ok(!text.includes(SECRET_COOKIE), 'cookie value in output');
  assert.ok(!text.includes(SECRET_QUERY), 'query string in output');
  assert.ok(shop.connections.every((c) => c.address === PUBLIC));
});

test('clean page gives only good findings', async (t) => {
  const clean = await useWorld(t, {
    'clean-page.example': (_request, response, { secure }) => {
      if (!secure) return send(response, '', { location: 'https://clean-page.example/' }, 301);
      send(response, page('<p>ok</p>'), {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'; img-src data:; frame-ancestors 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      });
    },
  });
  const result = await clean.scan('clean-page.example');
  assert.equal(result.status, 'complete', result.reason);
  assert.deepEqual(summary(result), [
    'cookies.none', 'third_parties.none', 'https.ok', 'headers.hsts', 'headers.csp', 'headers.nosniff', 'headers.referrer_policy', 'headers.frame_protection',
  ].map((id) => ({ id, label: 'good', items: [] })));
});

test('meta CSP and referrer count, except for frame-ancestors; report-only does not', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'; object-src 'none'"><meta name="referrer" content="no-referrer">`,
      { 'content-security-policy-report-only': "frame-ancestors 'none'" }),
  });
  const result = await shop.scan('demo-shop.example');
  const labels = Object.fromEntries(result.findings.map((f) => [f.id, f.label]));
  assert.equal(labels['headers.csp'], 'good');
  assert.equal(labels['headers.referrer_policy'], 'good');
  assert.equal(labels['headers.frame_protection'], 'review');
});

test('plain HTTP is not silently upgraded on an ordinary domain', async (t) => {
  const shop = await useWorld(t, { 'demo-shop-upgrade.com': simple('<p>plain</p>') });
  const result = await shop.scan('demo-shop-upgrade.com');
  assert.ok(ids(result).includes('https.no_redirect'), JSON.stringify(result));
  assert.ok(shop.connections.every((c) => c.port === 80));
});

test('hosts used by frames, workers and WebSockets are reported', async (t) => {
  const upgrade = (_request, socket) => { socket.on('error', () => {}); socket.destroy(); };
  const script = (body) => (_request, response) => send(response, body, { 'content-type': 'text/javascript', 'access-control-allow-origin': '*' });
  const shop = await useWorld(t, {
    'demo-shop.example': (request, response) => {
      if (request.url === '/w.js') return script("fetch('http://worker.other.example/a', {mode: 'no-cors'});")(request, response);
      if (request.url === '/sw.js') return script("self.addEventListener('install', (e) => e.waitUntil(fetch('https://sw.other.example/a', {mode: 'no-cors'})));")(request, response);
      send(response, page(`<iframe src="http://frame.other.example/"></iframe>
        <script>new Worker('/w.js'); new WebSocket('ws://socket.other.example/'); navigator.serviceWorker?.register('/sw.js').catch(() => {});</script>`));
    },
    'frame.other.example': simple('<img src="http://cdn.unknown-widget.example/in-frame.png">'),
    'cdn.unknown-widget.example': simple(''),
    'worker.other.example': simple(''),
    'socket.other.example': simple(''),
  }, { upgrade });
  const result = await shop.scan('demo-shop.example');
  const unknown = result.findings.find((f) => f.id === 'third_parties.unknown');
  assert.deepEqual(unknown.items, ['cdn.unknown-widget.example', 'frame.other.example', 'socket.other.example', 'worker.other.example']);
});

test('hostile cookie names are sanitised', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`<script>document.cookie = '<img>\\u00e9\\u202e' + 'a'.repeat(300) + '=1';</script>`),
  });
  const result = await shop.scan('demo-shop.example');
  const [item] = result.findings.find((f) => f.id === 'cookies.unknown').items;
  const name = item.replace(' (demo-shop.example)', '');
  assert.equal(name.length, 80);
  assert.match(name, /^[\x20-\x7e]+$/);
});

test('an error page is incomplete', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': (_q, response) => send(response, page('blocked'), {}, 403) });
  const result = await shop.scan('demo-shop.example');
  assert.deepEqual([result.status, result.reason], ['incomplete', 'http_status']);
  assert.ok(!result.findings.some((f) => f.label === 'good'));
});

test('a page that redirects itself before load is followed', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': (request, response) => (request.url === '/' ? send(response, page('<script>location.href = "/next"</script><img src="/slow">'))
      : request.url === '/slow' ? setTimeout(() => send(response), 500)
        : send(response, page('<script>document.cookie = "after=1"</script>'))),
  });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
  assert.ok(ids(result).includes('cookies.unknown'));
});

test('hosts used by a service worker are reported', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': (request, response, { secure }) => {
      if (!secure) return send(response, '', { location: 'https://demo-shop.example/' }, 301);
      if (request.url === '/sw.js') {
        return send(response, "self.addEventListener('install', (e) => e.waitUntil(fetch('https://sw.other.example/a', {mode: 'no-cors'})));", { 'content-type': 'text/javascript' });
      }
      send(response, page("<script>navigator.serviceWorker.register('/sw.js')</script>"));
    },
    'sw.other.example': simple(''),
  });
  const result = await shop.scan('demo-shop.example');
  assert.deepEqual(result.findings.find((f) => f.id === 'third_parties.unknown')?.items, ['sw.other.example']);
});

const hint = (href) => `<link rel="preconnect" href="${href}">`;

test('preconnect hints in the page, added by script and in the Link header are reported', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`${hint('https://cdn.unknown-widget.example')}
      <script>setTimeout(() => { const link = document.createElement('link'); link.rel = 'preconnect'; link.href = 'https://www.google-analytics.com'; document.head.append(link); }, 100);</script>`,
    { link: '<https://frame.other.example>; rel="preconnect", </style.css>; rel=preload; as=style' }),
    'cdn.unknown-widget.example': simple(''),
    'www.google-analytics.com': simple(''),
    'frame.other.example': simple(''),
  });
  const result = await shop.scan('demo-shop.example');
  assert.equal(result.status, 'complete', result.reason);
  const hosts = ['cdn.unknown-widget.example', 'frame.other.example', 'www.google-analytics.com'];
  assert.deepEqual([...result.preconnectHosts].sort(), hosts);
  const found = result.findings.filter((f) => f.check === 'third_parties');
  assert.deepEqual(found.map((f) => [f.id, f.label, f.items]), [
    ['third_parties.preconnect', 'review', ['cdn.unknown-widget.example', 'frame.other.example', 'www.google-analytics.com (Google Analytics)']],
  ]);
  assert.equal(result.counts.thirdPartyHosts, 3);
  assert.ok(!hosts.some((host) => result.unattributedHosts.includes(host)));
});

test('a first-party preconnect gives no finding', async (t) => {
  const shop = await useWorld(t, { 'demo-shop.example': simple(hint('https://static.demo-shop.example')), 'static.demo-shop.example': simple('') });
  const result = await shop.scan('demo-shop.example');
  assert.deepEqual(result.preconnectHosts, ['static.demo-shop.example'], 'the proxy saw the connection');
  assert.deepEqual(result.findings.filter((f) => f.check === 'third_parties').map((f) => f.id), ['third_parties.none']);
});

test('hints that open no connection give no finding', async (t) => {
  // Through a proxy, Chrome tells it nothing about an http:// preconnect.
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`<link rel="preconnect" href="http://cdn.unknown-widget.example">
      <link rel="dns-prefetch" href="https://frame.other.example">`),
    'cdn.unknown-widget.example': simple(''),
    'frame.other.example': simple(''),
  });
  const result = await shop.scan('demo-shop.example');
  assert.ok(!shop.lookups.includes('cdn.unknown-widget.example'), 'the proxy never saw it');
  assert.deepEqual(result.preconnectHosts, []);
  assert.ok(ids(result).includes('third_parties.none'));
});

test('a preconnect to a private address is refused, and a flagged one is a fix', async (t) => {
  const shop = await useWorld(t, {
    'demo-shop.example': simple(`${hint('https://intranet.example')}${hint('https://127.0.0.1')}${hint('https://bad.example')}`),
  }, { resolve: { 'intranet.example': ok('10.0.0.5'), 'bad.example': { status: 'flagged' } } });
  const result = await shop.scan('demo-shop.example');
  assert.equal(blockedReason(result, 'intranet.example'), 'private_address');
  assert.equal(shop.canary.connections, 0);
  assert.ok(shop.connections.every((c) => c.address === PUBLIC));
  assert.deepEqual(result.preconnectHosts, ['bad.example']);
  assert.deepEqual(result.findings.filter((f) => f.check === 'third_parties').map((f) => [f.id, f.items]), [['third_parties.flagged', ['bad.example']]]);
});
