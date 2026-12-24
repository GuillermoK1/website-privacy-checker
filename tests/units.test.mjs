import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { isPublicAddress } from '../scripts/lib/address.mjs';
import { findBrowser, preconnectLinks, reduceHeaders } from '../scripts/lib/browser.mjs';
import { cleanHost, cleanName, validateDomain } from '../scripts/lib/domain.mjs';
import { createResolver } from '../scripts/lib/resolver.mjs';
import { evaluate, trackerForCookie, trackerForHost } from '../scripts/lib/rules.mjs';

test('domain validator accepts public domains', () => {
  for (const [input, expected] of [
    ['example.com', 'example.com'],
    ['  WWW.Example.CO.UK ', 'www.example.co.uk'],
    ['bücher.de', 'xn--bcher-kva.de'],
    ['expired.badssl.com', 'expired.badssl.com'],
    ['malware.testcategory.com', 'malware.testcategory.com'],
  ]) assert.equal(validateDomain(input), expected);
});

test('domain validator rejects everything else with a code', () => {
  for (const [input, code] of [
    ['', 'empty'], [undefined, 'empty'],
    ['http://example.com', 'scheme'],
    ['example.com/path', 'path'], ['example.com?q=1', 'path'], ['example.com\\x', 'path'],
    ['example.com:8080', 'port'],
    ['user@example.com', 'username'],
    ['example.com.', 'trailing_dot'], ['example.com。', 'trailing_dot'],
    ['exa mple.com', 'characters'], ['ex%41mple.com', 'characters'], ['a_b.com', 'characters'], ['-a.com', 'characters'], ['a..com', 'characters'],
    ['localhost', 'not_public'], ['printer.local', 'not_public'], ['db.internal', 'not_public'], ['shop.example', 'not_public'],
    ['com', 'not_public'], ['co.uk', 'not_public'], ['intranet', 'not_public'], ['site.notarealsuffix', 'not_public'],
    ['127.0.0.1', 'ip_address'], ['8.8.8.8', 'ip_address'], ['2130706433', 'ip_address'], ['0x7f000001', 'ip_address'],
    ['0x7f.0.0.1', 'ip_address'], ['0177.0.0.1', 'ip_address'], ['127.1', 'ip_address'], ['１２７.０.０.１', 'ip_address'],
    ['127。0。0。1', 'ip_address'], ['[::1]', 'ip_address'], ['::1', 'ip_address'], ['[2606:4700::1]', 'ip_address'],
    ['x'.repeat(260) + '.com', 'too_long'],
  ]) {
    assert.throws(() => validateDomain(input), (error) => error.code === code && error.message.length > 0, `${input} should give ${code}`);
  }
});

test('address classifier', () => {
  for (const address of ['93.184.216.34', '1.1.1.1', '100.63.255.255', '172.32.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8', '2001:4860:4860::8888']) {
    assert.equal(isPublicAddress(address), true, address);
  }
  for (const address of [
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '127.255.255.254', '169.254.169.254', '172.16.0.1', '172.31.255.255',
    '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255',
    '::', '::1', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '64:ff9b::a00:1', '::ffff:127.0.0.1', '::ffff:a00:1', '::127.0.0.1',
    '2001::1', '2001:db8::1', '2002:7f00:1::', '3fff::1', '100::1', 'fe80::1%eth0', '2606:4700::1%1',
    'example.com', '', '127.1', '010.0.0.1', '[::1]', null, undefined, 8,
  ]) {
    assert.equal(isPublicAddress(address), false, String(address));
  }
});

function reply(type, data, extra = {}) {
  return { Status: 0, Answer: data.map((value) => ({ type, data: value })), ...extra };
}
const resolverFor = (a, aaaa) => createResolver({ request: async (_name, type) => (type === 'A' ? a : aaaa) });

test('resolver result types', async () => {
  const none = { Status: 0 };
  assert.deepEqual(await resolverFor(reply(1, ['93.184.216.34']), reply(28, ['2606:4700::1']))('a.com'), { status: 'ok', addresses: ['93.184.216.34', '2606:4700::1'] });
  assert.deepEqual(await resolverFor({ Status: 3 }, { Status: 3 })('a.com'), { status: 'not_found' });
  assert.deepEqual(await resolverFor({ Status: 2 }, { Status: 2 })('a.com'), { status: 'not_found' });
  // Only type 1 and 28 answers count.
  assert.deepEqual(await resolverFor(reply(5, ['other.com.']), none)('a.com'), { status: 'not_found' });
  const censored = { Comment: ['EDE(16): Censored'] };
  assert.deepEqual(await resolverFor(reply(1, ['0.0.0.0'], censored), reply(28, ['::'], censored))('a.com'), { status: 'flagged' });
  assert.deepEqual(await resolverFor(reply(1, ['0.0.0.0'], { Comment: 'EDE(16): Censored' }), none)('a.com'), { status: 'flagged' });
  // An ordinary 0.0.0.0 record is not flagged; the address check refuses it.
  assert.deepEqual(await resolverFor(reply(1, ['0.0.0.0']), none)('a.com'), { status: 'ok', addresses: ['0.0.0.0'] });
});

test('resolver is unavailable when the service cannot be reached, and caches per resolver', async () => {
  assert.deepEqual(await createResolver({ request: async () => { throw new Error('offline'); } })('a.com'), { status: 'unavailable' });
  assert.deepEqual(await createResolver({ request: async () => 'garbage' })('a.com'), { status: 'unavailable' });
  let calls = 0;
  const resolve = createResolver({ request: async () => { calls += 1; return { Status: 3 }; } });
  await resolve('a.com');
  await resolve('a.com');
  assert.equal(calls, 2);
});

test('scanned strings are reduced on entry', () => {
  assert.equal(cleanHost('Exa<mple>.com. \u0007'), 'example.com');
  const name = cleanName(`<img src=x>\u0000\u001b[31m\n\u202e${'a'.repeat(500)}`);
  assert.equal(name.length, 80);
  assert.match(name, /^[\x20-\x7e]*$/);
});

test('headers are reduced to the five checks', () => {
  const none = { hsts: false, csp: false, nosniff: false, referrerPolicy: false, frameProtection: false };
  assert.deepEqual(reduceHeaders({}), none);
  assert.deepEqual(reduceHeaders({ 'content-security-policy-report-only': "default-src 'self'; frame-ancestors 'none'", 'strict-transport-security': 'max-age=0', 'x-frame-options': 'ALLOW-FROM x', 'referrer-policy': 'nonsense' }), none);
  assert.deepEqual(reduceHeaders({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" }), { ...none, csp: true, frameProtection: true });
});

test('Link headers give their preconnect addresses only', () => {
  const header = '<https://a.com>; rel=preconnect, <//b.com>; crossorigin; rel="dns-prefetch PRECONNECT"\n<https://c.com>; rel=dns-prefetch, </x?a,b>; rel=preload, <https://[bad>; rel=preconnect';
  assert.deepEqual(preconnectLinks(header, 'https://shop.com/'), ['https://a.com/', 'https://b.com/']);
  assert.deepEqual(preconnectLinks(undefined, 'https://shop.com/'), []);
});

test('tracker matching is precise', () => {
  assert.equal(trackerForHost('www.google-analytics.com').id, 'google-analytics');
  assert.equal(trackerForHost('www.google.com'), null);
  assert.equal(trackerForHost('notgoogle-analytics.com'), null);
  assert.equal(trackerForHost('facebook.com').label, 'review');
  assert.equal(trackerForCookie('_ga_AB12').id, 'google-analytics');
  assert.equal(trackerForCookie('_gallery'), null);
  assert.equal(trackerForCookie('mp_abc_mixpanel').id, 'mixpanel');
  assert.equal(trackerForCookie('mp_abc'), null);
  assert.equal(trackerForCookie('_pk_id.1.abcd').id, 'matomo');
});

test('tracker and rule text files are well formed', () => {
  const load = (file) => JSON.parse(readFileSync(new URL(`../references/${file}`, import.meta.url), 'utf8'));
  const { trackers } = load('trackers.json');
  assert.ok(trackers.length >= 30);
  assert.equal(new Set(trackers.map((t) => t.id)).size, trackers.length);
  for (const tracker of trackers) {
    assert.ok(tracker.id && tracker.name && tracker.company && tracker.category && tracker.hosts.length, tracker.id);
    assert.ok(!tracker.hosts.includes('google.com'));
  }
  assert.equal(load('rule-texts.json').lastReviewed, '2026-12-24');
});

test('an incomplete scan never reports good for what was not fully seen', () => {
  const data = {
    domain: 'a.com', finalHost: 'a.com', https: 'ok', meta: { csp: false, referrer: false }, cookies: [], requestHosts: ['a.com'], preconnectHosts: [], blockedHosts: [],
    headers: { hsts: true, csp: true, nosniff: true, referrerPolicy: true, frameProtection: true },
  };
  const timedOut = evaluate({ ...data, incomplete: 'timeout' });
  assert.ok(!timedOut.findings.some((f) => ['cookies.none', 'third_parties.none'].includes(f.id)));
  assert.deepEqual(timedOut.notChecked, ['cookies', 'third_parties']);
  const errorPage = evaluate({ ...data, incomplete: 'http_status' });
  assert.equal(errorPage.findings.filter((f) => f.label === 'good').length, 0);
  assert.deepEqual(errorPage.notChecked, ['cookies', 'third_parties', 'https', 'headers']);
});

test('CHROME_PATH overrides the search', () => {
  assert.equal(findBrowser({ CHROME_PATH: process.execPath }), process.execPath);
  assert.equal(findBrowser({ CHROME_PATH: '/nonexistent/browser' }), null);
  assert.ok(findBrowser({ ...process.env, CHROME_PATH: '' }), 'Chrome or Edge is needed for the tests');
});

test('command line refuses bad input with exit code 2', () => {
  const script = fileURLToPath(new URL('../scripts/scan.mjs', import.meta.url));
  for (const [args, reason] of [
    [[], 'usage'], [['--no-sandbox'], 'usage'], [['example.com', '--insecure'], 'usage'],
    [['a.com', 'b.com'], 'usage'], [['127.0.0.1'], 'ip_address'], [['http://example.com'], 'scheme'],
  ]) {
    const run = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 20_000 });
    assert.equal(run.status, 2, args.join(' '));
    const output = JSON.parse(run.stdout);
    assert.equal(output.status, 'refused');
    assert.equal(output.reason, reason);
  }
});
