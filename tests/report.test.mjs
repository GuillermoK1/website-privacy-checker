import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import puppeteer from 'puppeteer-core';
import { findBrowser } from '../scripts/lib/browser.mjs';
import { renderReport } from '../scripts/lib/report.mjs';
import { parseContact, scanAndReport } from '../scripts/scan.mjs';
import { SECRET_COOKIE, SECRET_QUERY, demoSites } from './demo-shop.mjs';
import { createWorld, page, send } from './helpers.mjs';

const SOURCES = JSON.parse(readFileSync(new URL('../references/rule-texts.json', import.meta.url), 'utf8')).sources;

const HOSTILE = [
  '<script>window.pwned = 1</script> (demo-shop.example)',
  '<img src="https://evil.example/x" onerror="window.pwned=1">',
  '"><a href="https://evil.example/">link</a>',
  "</ul></main><meta http-equiv=refresh content='0;url=https://evil.example/'>",
  `${'W'.repeat(80)} (${'h'.repeat(63)}.${'i'.repeat(63)}.example)`,
];

function sample(overrides = {}, items = HOSTILE) {
  const finding = (id, label, more = {}) => ({ id, check: 'cookies', label, title: `Title ${id}`, explanation: 'Explanation.', action: 'Action.', items: [], ...more });
  return {
    status: 'complete',
    reason: null,
    domain: 'demo-shop.example',
    finalHost: 'demo-shop.example',
    scannedAt: '2026-12-24T12:00:00.000Z',
    notChecked: [],
    findings: [
      finding('a', 'fix', { items }),
      finding('b', 'review', { sample: "Content-Security-Policy: default-src 'self'" }),
      finding('c', 'good'),
    ],
    ...overrides,
  };
}

const hrefs = (html) => [...html.matchAll(/href="([^"]*)"/g)].map((match) => match[1].replace(/&amp;/g, '&'));

async function folder(t) {
  const dir = await mkdtemp(path.join(tmpdir(), 'privacy-report-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

/** Opens a local report and returns what the browser made of it. */
async function inBrowser(t, html, width = 360) {
  const dir = await folder(t);
  const file = path.join(dir, 'report.html');
  writeFileSync(file, html);
  const browser = await puppeteer.launch({ executablePath: findBrowser(), headless: true, pipe: true, ignoreDefaultArgs: ['--no-sandbox'] });
  try {
    const tab = await browser.newPage();
    const requests = [];
    tab.on('request', (request) => requests.push(request.url()));
    await tab.setViewport({ width, height: 700 });
    await tab.goto(pathToFileURL(file).href, { waitUntil: 'load' });
    await new Promise((done) => setTimeout(done, 300));
    const seen = await tab.evaluate(() => ({
      pwned: window.pwned ?? null,
      tags: [...document.querySelectorAll('*')].map((element) => element.tagName).join(' '),
      width: document.documentElement.scrollWidth,
      text: document.body.innerText,
      url: location.href,
    }));
    return { ...seen, requests, file: pathToFileURL(file).href };
  } finally {
    await browser.close();
  }
}

test('hostile text in a report stays inert, loads nothing and fits 360 px', async (t) => {
  const hostile = await inBrowser(t, renderReport(sample({ finalHost: HOSTILE[2], domain: 'demo-shop.example' }), { contact: 'mailto:help@shop.example' }));
  const plain = await inBrowser(t, renderReport(sample({ finalHost: 'other.example' }, HOSTILE.map((_, i) => `item${i}`)), { contact: 'mailto:help@shop.example' }));
  assert.equal(hostile.pwned, null);
  assert.equal(hostile.tags, plain.tags, 'scanned text created elements');
  assert.ok(!/SCRIPT|IMG/.test(hostile.tags));
  assert.deepEqual(hostile.requests, [hostile.file]);
  assert.equal(hostile.url, hostile.file);
  assert.ok(hostile.text.includes('<script>window.pwned = 1</script>'), 'shown as text');
  assert.ok(hostile.width <= 360, `page is ${hostile.width} px wide`);
});

test('only the fixed sources and the contact address are links', () => {
  const html = renderReport(sample({ finalHost: 'https://evil.example/' }), { contact: 'https://help.example.com/?a=1&b=2' });
  assert.deepEqual(hrefs(html), [...SOURCES, 'https://help.example.com/?a=1&b=2']);
  assert.ok(!/<script|\ssrc=|url\(|@import|<link/i.test(html.replace(/&lt;.*?&gt;/g, '').replace(/<li>.*?<\/li>/g, '')));
  assert.match(html, /<html lang="en">/);
  assert.match(html, /content="default-src 'none'; style-src 'unsafe-inline';/);
  assert.deepEqual(hrefs(renderReport(sample())), SOURCES);
});

test('long lists show 15 items and a count of the rest', () => {
  const html = renderReport(sample({}, Array.from({ length: 40 }, (_, i) => `host-${i}.example`)));
  assert.ok(html.includes('host-14.example') && !html.includes('host-15.example'));
  assert.ok(html.includes('and 25 more'));
});

test('missing headers share one card, and the counts match the cards', () => {
  const header = (name) => ({ id: `headers.${name}`, check: 'headers', label: 'review', title: name, explanation: `Sentence about ${name}.`, action: 'Action.', items: [], sample: `Sample-${name}: 1` });
  const names = ['hsts', 'csp', 'nosniff', 'referrer_policy', 'frame_protection'];
  const html = renderReport(sample({ findings: [...sample().findings, ...names.map(header)] }));
  assert.equal(html.match(/<article class="card review">/g).length, 2);
  assert.match(html, /Review \(2\)<\/h2>/);
  assert.match(html, /1 thing to fix and 2 to review/);
  assert.match(html, /<h3>5 security settings to add<\/h3>/);
  for (const name of names) assert.ok(html.includes(`Sentence about ${name}.`) && html.includes(`Sample-${name}: 1`), name);
  assert.match(html, /HSTS[\s\S]*Content Security Policy[\s\S]*Frame protection/);
});

test('an incomplete report never reads as a clean result', () => {
  for (const reason of ['invalid_certificate', 'no_https', 'timeout', 'navigation_failed', 'http_status', 'truncated']) {
    const good = sample().findings.filter((f) => f.label === 'good');
    const html = renderReport(sample({ status: 'incomplete', reason, notChecked: ['cookies', 'third_parties'], findings: good }));
    assert.match(html, /Incomplete scan/);
    assert.match(html, /This is not a clean result/);
    assert.match(html, /Not checked:[\s\S]*Cookies[\s\S]*Other companies contacted/);
    assert.match(html, /This scan is incomplete/);
    assert.ok(!/nothing to fix/i.test(html));
  }
});

test('the contact address accepts only https, http and mailto', () => {
  assert.equal(parseContact('https://example.com/contact'), 'https://example.com/contact');
  assert.equal(parseContact('mailto:a@example.com'), 'mailto:a@example.com');
  for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd', 'ftp://example.com', 'example.com', 'https:', 'https://', 'mailto:', 'https://a b', ' https://example.com', '']) {
    assert.equal(parseContact(bad), null, bad);
  }
});

test('command line refuses bad --contact and --out values', async (t) => {
  const dir = await folder(t);
  const file = path.join(dir, 'file.txt');
  writeFileSync(file, 'x');
  const script = fileURLToPath(new URL('../scripts/scan.mjs', import.meta.url));
  for (const [args, reason] of [
    [['--contact', 'javascript:alert(1)'], 'bad_contact'],
    [['--contact', ''], 'bad_contact'],
    [['--out', path.join(dir, 'missing')], 'bad_out'],
    [['--out', file], 'bad_out'],
    [['--out', ''], 'bad_out'],
    [['--out'], 'usage'],
  ]) {
    const run = spawnSync(process.execPath, [script, 'example.com', ...args], { cwd: dir, encoding: 'utf8', timeout: 20_000 });
    assert.equal(run.status, 2, args.join(' '));
    const output = JSON.parse(run.stdout);
    assert.deepEqual([output.status, output.reason, output.reportPath], ['refused', reason, null], args.join(' '));
  }
  assert.deepEqual(readdirSync(dir), ['file.txt']);
});

test('a scan writes a report without cookie values or query strings', async (t) => {
  const dir = await folder(t);
  const shop = await createWorld({
    ...demoSites,
    'demo-shop.example': (request, response) => {
      if (request.url !== '/') return send(response);
      send(response, page(`
        <script>document.cookie = '<script>window.pwned(1)</scr' + 'ipt>=${SECRET_COOKIE}';</script>
        <img src="http://cdn.unknown-widget.example/p?k=${SECRET_QUERY}">
        <script>fetch('/a?token=${SECRET_QUERY}')</script>`), { 'set-cookie': `session=${SECRET_COOKIE}` });
    },
  });
  t.after(() => shop.close());
  const result = await scanAndReport('demo-shop.example', { out: dir }, shop.options());
  assert.equal(result.status, 'complete', result.reason);
  assert.match(path.basename(result.reportPath), /^privacy-report-demo-shop\.example-\d{4}-\d{2}-\d{2}\.html$/);
  assert.equal(path.dirname(result.reportPath), dir);
  const html = readFileSync(result.reportPath, 'utf8');
  assert.ok(html.includes('&lt;script&gt;window.pwned(1)&lt;/script&gt;'), 'hostile cookie name is escaped');
  assert.ok(!html.includes('<script'));
  assert.ok(!html.includes(SECRET_COOKIE) && !html.includes(SECRET_QUERY));
  assert.ok(!JSON.stringify(result).includes(SECRET_COOKIE));
});

test('incomplete scans write a report; refused and failed scans write none', async (t) => {
  for (const [sites, options, status, files] of [
    [{ 'demo-shop.example': (_q, r) => send(r, page('no'), {}, 403) }, {}, 'incomplete', 1],
    [{}, { resolve: { 'demo-shop.example': { status: 'flagged' } } }, 'refused', 0],
    [{}, { resolve: { 'demo-shop.example': { status: 'unavailable' } } }, 'failed', 0],
  ]) {
    const dir = await folder(t);
    const shop = await createWorld(sites, options);
    t.after(() => shop.close());
    const result = await scanAndReport('demo-shop.example', { out: dir }, shop.options());
    assert.equal(result.status, status, result.reason);
    assert.equal(readdirSync(dir).length, files);
    assert.equal(result.reportPath !== null, files === 1);
    if (files) assert.ok(existsSync(result.reportPath) && readFileSync(result.reportPath, 'utf8').includes('Incomplete scan'));
  }
});
