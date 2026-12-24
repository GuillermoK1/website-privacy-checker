import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import puppeteer from 'puppeteer-core';
import { cleanHost, cleanName } from './domain.mjs';
import { createProxy } from './proxy.mjs';
import { createResolver } from './resolver.mjs';

const DEFAULT_LIMITS = { total: 60_000, response: 15_000, quiet: 2_000, settle: 10_000, connect: 10_000 };
const MAX_HOSTS = 500;
const MAX_COOKIES = 300;
const MAX_HINTS = 500;
const MAX_PRECONNECT = 100;
const MAX_CHAIN = 20;
const REFUSALS = new Set(['private_address', 'flagged', 'port', 'not_found']);
const REFERRER_POLICIES = new Set(['no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url']);

export class ScanError extends Error {
  /** @param {'failed'|'refused'} status @param {string} code */
  constructor(status, code) {
    super(code);
    this.name = 'ScanError';
    this.status = status;
    this.code = code;
  }
}

/** Chrome first, then Edge. CHROME_PATH overrides. @returns {string | null} */
export function findBrowser(env = process.env, platform = process.platform) {
  // Windows variable names ignore case, but a copy of process.env does not.
  const variable = (name) => (platform === 'win32'
    ? env[Object.keys(env).find((key) => key.toUpperCase() === name && env[key]) ?? name]
    : env[name]);
  const override = variable('CHROME_PATH');
  if (override) return existsSync(override) ? override : null;
  let candidates;
  if (platform === 'win32') {
    const roots = [variable('PROGRAMFILES'), variable('PROGRAMFILES(X86)'), variable('LOCALAPPDATA')].filter(Boolean);
    candidates = ['Google\\Chrome\\Application\\chrome.exe', 'Microsoft\\Edge\\Application\\msedge.exe']
      .flatMap((file) => roots.map((root) => path.win32.join(root, file)));
  } else if (platform === 'darwin') {
    const roots = ['/Applications', path.posix.join(env.HOME ?? '/', 'Applications')];
    candidates = ['Google Chrome.app/Contents/MacOS/Google Chrome', 'Microsoft Edge.app/Contents/MacOS/Microsoft Edge']
      .flatMap((file) => roots.map((root) => path.posix.join(root, file)));
  } else {
    candidates = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'microsoft-edge-stable']
      .map((name) => `/usr/bin/${name}`);
  }
  return candidates.find((candidate) => existsSync(candidate)) ?? null;
}

/** @param {number} proxyPort */
function launchArgs(proxyPort) {
  return [
    `--proxy-server=http://127.0.0.1:${proxyPort}`,
    // Without this the browser reaches loopback addresses directly.
    '--proxy-bypass-list=<-loopback>',
    // No local DNS lookups and no direct connections by name or address.
    '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
    '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    // puppeteer merges this with its own --disable-features list.
    '--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeV2ForTypicallySecureUsers,HttpsFirstModeIncognito',
    '--disable-component-update',
    '--no-default-browser-check',
    '--no-pings',
  ];
}

function hostOf(url) {
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) return null;
    return cleanHost(parsed.hostname.replace(/^\[|\]$/g, '')) || null;
  } catch {
    return null;
  }
}

/** Reduces the response headers to the five checks. Header values go no further. */
export function reduceHeaders(headers) {
  const values = (name) => String(headers[name] ?? '').toLowerCase().split('\n').filter((v) => v.trim());
  // Several CSP headers arrive joined by newlines or commas. Each part is one policy.
  const directives = values('content-security-policy')
    .flatMap((line) => line.split(','))
    .flatMap((policy) => policy.split(';'))
    .map((directive) => directive.trim())
    .filter(Boolean);
  const tokens = (name) => values(name).flatMap((line) => line.split(',')).map((token) => token.trim());
  const hsts = /max-age\s*=\s*"?(\d+)/.exec(values('strict-transport-security')[0] ?? '');
  const frameAncestors = directives.some((d) => d.startsWith('frame-ancestors'));
  return {
    hsts: Boolean(hsts && Number(hsts[1]) > 0),
    csp: directives.length > 0,
    nosniff: tokens('x-content-type-options')[0] === 'nosniff',
    referrerPolicy: tokens('referrer-policy').some((token) => REFERRER_POLICIES.has(token)),
    frameProtection: frameAncestors || tokens('x-frame-options').some((t) => t === 'deny' || t === 'sameorigin'),
  };
}

/** Addresses a Link response header asks the browser to connect to in advance. */
export function preconnectLinks(header, base) {
  const links = [];
  for (const [, target, parameters] of String(header ?? '').matchAll(/<([^<>]*)>([^<]*)/g)) {
    const rel = /;\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,"]+))/i.exec(parameters);
    if (!(rel?.[1] ?? rel?.[2] ?? '').toLowerCase().split(/\s+/).includes('preconnect')) continue;
    try {
      links.push(new URL(target.trim(), base).href);
    } catch { /* not an address */ }
    if (links.length >= MAX_HINTS) break;
  }
  return links;
}

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function within(promise, ms) {
  let timer;
  const timeout = new Promise((_, fail) => { timer = setTimeout(() => fail(new Error('timeout')), ms); });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Opens the homepage of an already validated domain and records what it does.
 * The options after `domain` exist so that tests can inject fakes. None of them
 * is reachable from the command line or the environment.
 * @param {string} domain
 * @param {object} [options]
 * @param {Parameters<typeof createProxy>[0]['resolve']} [options.resolve]
 * @param {Parameters<typeof createProxy>[0]['connect']} [options.connect]
 * @param {Partial<typeof DEFAULT_LIMITS>} [options.limits]
 * @param {string[]} [options.extraLaunchArgs] tests only
 * @param {AbortSignal} [options.signal]
 * @param {(info: {browserProcess: any, proxyPort: number, profileDir: string}) => void} [options.onLaunch]
 * @param {(info: {profileDir: string}) => unknown} [options.beforeCleanup]
 */
export async function observe(domain, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const executablePath = findBrowser();
  if (!executablePath) throw new ScanError('failed', 'no_browser');

  let stop;
  const stopped = new Promise((_, reject) => { stop = (code) => reject(new ScanError('failed', code)); });
  stopped.catch(() => {});
  const onSignal = () => stop('interrupted');
  if (options.signal?.aborted) onSignal();
  options.signal?.addEventListener('abort', onSignal, { once: true });

  let proxy;
  let browser;
  let profileDir;
  try {
    proxy = await createProxy({
      resolve: options.resolve ?? createResolver(),
      connect: options.connect,
      onAbort: (code) => stop(code),
      connectTimeoutMs: limits.connect,
    });
    profileDir = await mkdtemp(path.join(tmpdir(), 'privacy-scan-'));
    const launching = puppeteer.launch({
      executablePath,
      headless: true,
      pipe: true,
      userDataDir: profileDir,
      args: [...launchArgs(proxy.port), ...(options.extraLaunchArgs ?? [])],
      // --no-sandbox is filtered out because an environment variable can make puppeteer add it.
      ignoreDefaultArgs: ['--no-sandbox', '--disable-popup-blocking'],
      acceptInsecureCerts: false,
      downloadBehavior: { policy: 'deny' },
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
      protocolTimeout: 30_000,
      defaultViewport: { width: 1366, height: 768 },
    }).then((launched) => { browser = launched; return launched; });
    try {
      await Promise.race([launching, stopped]);
    } catch (error) {
      await launching.catch(() => {});
      throw error instanceof ScanError ? error : new ScanError('failed', 'browser_start');
    }
    options.onLaunch?.({ browserProcess: browser.process(), proxyPort: proxy.port, profileDir });
    return await Promise.race([collect(browser, proxy, domain, limits), stopped]);
  } finally {
    options.signal?.removeEventListener('abort', onSignal);
    await closeBrowser(browser);
    await proxy?.close();
    if (profileDir) {
      try { await options.beforeCleanup?.({ profileDir }); } catch { /* diagnostics only */ }
      // Windows releases profile file locks a little after the browser exits.
      await rm(profileDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }).catch(() => {
        process.stderr.write('Warning: the temporary browser profile could not be removed.\n');
      });
    }
  }
}

async function closeBrowser(browser) {
  if (!browser) return;
  const child = browser.process();
  try {
    await within(browser.close(), 10_000);
  } catch {
    child?.kill('SIGKILL');
  }
  if (child && child.exitCode === null && child.signalCode === null) {
    await within(new Promise((done) => child.once('exit', done)), 5_000).catch(() => child.kill('SIGKILL'));
  }
}

async function collect(browser, proxy, domain, limits) {
  const requestHosts = new Set();
  const inFlight = new Set();
  let lastActivity = Date.now();
  let truncated = false;

  function addHost(url) {
    const host = hostOf(url);
    if (!host || requestHosts.has(host)) return;
    if (requestHosts.size >= MAX_HOSTS) truncated = true;
    else requestHosts.add(host);
  }

  // Network events from the page and, by auto-attach, from its frames and workers.
  async function instrument(session, filter) {
    session.on('sessionattached', (child) => { instrument(child).catch(() => {}); });
    const autoAttach = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
    if (filter) {
      await session.send('Target.setAutoAttach', { ...autoAttach, filter });
      return;
    }
    session.on('Network.requestWillBeSent', (event) => {
      addHost(event.request.url);
      inFlight.add(event.requestId);
      lastActivity = Date.now();
    });
    const finished = (event) => {
      inFlight.delete(event.requestId);
      lastActivity = Date.now();
    };
    session.on('Network.loadingFinished', finished);
    session.on('Network.loadingFailed', finished);
    session.on('Network.webSocketCreated', (event) => addHost(event.url));
    // Sent together: a paused target answers once it has been resumed.
    await Promise.allSettled([
      session.send('Network.enable'),
      session.send('Target.setAutoAttach', autoAttach),
      session.send('Runtime.runIfWaitingForDebugger'),
    ]);
  }

  const browserVersion = cleanName(await browser.version());
  await instrument(await browser.target().createCDPSession(), [{ type: 'service_worker' }, { type: 'shared_worker' }]);
  const page = await browser.newPage();
  await instrument(await page.createCDPSession());

  browser.on('targetcreated', async (target) => {
    if (target.type() !== 'page' || target === page.target()) return;
    try { await (await target.page())?.close(); } catch { /* already gone */ }
  });
  page.on('dialog', (dialog) => { dialog.dismiss().catch(() => {}); });

  const chain = [];
  /** @type {{url: string, status: number, headers: ReturnType<typeof reduceHeaders>, preconnect: string[]} | null} */
  let mainDocument = null;
  let lastNavigation = '';
  let navigationError = '';
  let hstsPreload = false;
  let notify = () => {};

  const isMainNavigation = (request) => request.isNavigationRequest() && request.frame() === page.mainFrame();
  page.on('request', (request) => {
    if (!isMainNavigation(request)) return;
    lastNavigation = request.url();
    navigationError = '';
    const host = hostOf(lastNavigation);
    if (!host) return;
    const entry = `${new URL(lastNavigation).protocol}//${host}`;
    if (chain.at(-1) !== entry && chain.length < MAX_CHAIN) chain.push(entry);
  });
  page.on('response', (response) => {
    if (!isMainNavigation(response.request())) return;
    const headers = response.headers();
    if (response.status() === 307 && headers['non-authoritative-reason'] === 'HSTS') hstsPreload = true;
    if (response.status() >= 300 && response.status() < 400) return;
    mainDocument = {
      url: response.url(),
      status: response.status(),
      headers: reduceHeaders(headers),
      preconnect: preconnectLinks(headers.link, response.url()),
    };
    notify();
  });
  page.on('requestfailed', (request) => {
    if (!isMainNavigation(request)) return;
    navigationError = request.failure()?.errorText ?? 'failed';
    notify();
  });

  const deadline = Date.now() + limits.total;
  const remaining = () => Math.max(1, deadline - Date.now());

  /** Loads one start address. Returns 'loaded', 'slow' or an error code. */
  async function visit(url) {
    mainDocument = null;
    navigationError = '';
    let outcome = null;
    const responded = new Promise((done) => { notify = () => done(undefined); });
    const navigation = page.goto(url, { waitUntil: 'load', timeout: remaining() }).then(
      () => { outcome = 'loaded'; },
      (error) => {
        outcome = error.name === 'TimeoutError' ? 'slow' : (/net::ERR_[A-Z0-9_]+/.exec(error.message)?.[0] ?? 'error');
      },
    );
    let timer;
    const tooSlow = new Promise((done) => { timer = setTimeout(done, Math.min(limits.response, remaining())); });
    await Promise.race([navigation, responded, tooSlow]);
    clearTimeout(timer);
    if (!mainDocument && outcome === null) return navigationError || 'no_response';
    await navigation;
    if (outcome === 'loaded') return 'loaded';
    if (outcome !== 'slow') {
      // A download gets a response but never becomes a page.
      if (page.url() === 'about:blank') {
        mainDocument = null;
      } else if (mainDocument) {
        // The page moved on by itself before it finished loading. Wait for where it went.
        const done = await page.waitForFunction('document.readyState === "complete"', { timeout: remaining() }).then(() => true, () => false);
        if (done) return 'loaded';
      }
    }
    if (mainDocument) return 'slow';
    return navigationError || (outcome === 'slow' ? 'no_response' : outcome);
  }

  let outcome = await visit(`http://${domain}/`);
  let https = null;
  let incomplete = null;

  const refusal = () => {
    const reason = proxy.blocked.get(hostOf(lastNavigation));
    return REFUSALS.has(reason) ? reason : null;
  };
  const isCertificate = () => /ERR_CERT_/.test(`${outcome} ${navigationError}`);

  if (!mainDocument) {
    const reason = refusal();
    if (reason) throw new ScanError('refused', reason);
    if (/ERR_ABORTED/.test(outcome)) throw new ScanError('failed', 'download_or_aborted');
    // Port 80 refused or silent: try HTTPS, unless the site already sent us there.
    if (!isCertificate() && lastNavigation.startsWith('http:')) outcome = await visit(`https://${domain}/`);
    if (!mainDocument) {
      const later = refusal();
      if (later) throw new ScanError('refused', later);
      const sentToHttps = chain.length > 1 && chain.at(-1).startsWith('https:') && chain[0].startsWith('http:')
        && chain.at(-2).startsWith('http:') && chain.at(-1) !== `https://${domain}`;
      if (isCertificate()) {
        https = 'invalid_certificate';
        incomplete = 'invalid_certificate';
      } else if (/ERR_SSL_/.test(outcome) || sentToHttps) {
        https = 'unavailable';
        incomplete = 'no_https';
      } else {
        throw new ScanError('failed', 'unreachable');
      }
    }
  }

  let meta = { csp: false, referrer: false };
  let pageHints = [];
  if (mainDocument) {
    if (outcome === 'loaded') {
      const settleEnd = Math.min(Date.now() + limits.settle, deadline);
      while (Date.now() < settleEnd && !(inFlight.size === 0 && Date.now() - lastActivity >= limits.quiet)) {
        await sleep(50);
      }
    } else {
      incomplete = 'timeout';
    }
    try {
      const found = await within(page.evaluate((max) => ({
        preconnect: [...document.querySelectorAll('link[rel~="preconnect" i][href]')].slice(0, max).map((element) => element.href),
        csp: Boolean(document.querySelector('meta[http-equiv="content-security-policy" i][content]')),
        referrer: Boolean(document.querySelector('meta[name="referrer" i][content]')),
      }), MAX_HINTS), 3_000);
      pageHints = Array.isArray(found?.preconnect) ? found.preconnect.slice(0, MAX_HINTS) : [];
      meta = { csp: found?.csp === true, referrer: found?.referrer === true };
    } catch {
      incomplete ??= 'timeout';
    }
    https = mainDocument.url.startsWith('https:') ? 'ok' : 'no_redirect';
    if (navigationError && /ERR_CERT_/.test(navigationError)) https = 'invalid_certificate';
    if (navigationError) incomplete ??= 'navigation_failed';
    if (mainDocument.status >= 400) incomplete = 'http_status';
  }
  if (truncated) incomplete ??= 'truncated';

  // Cookie values are dropped here and go no further.
  const allCookies = await within(browser.cookies(), 10_000);
  if (allCookies.length > MAX_COOKIES) incomplete ??= 'truncated';
  const cookies = allCookies.slice(0, MAX_COOKIES).map((cookie) => ({
    name: cleanName(cookie.name),
    domain: cleanHost(cookie.domain.replace(/^\./, '')),
    session: cookie.session || cookie.expires < 0,
    lifetimeDays: cookie.session || cookie.expires < 0 ? null : Math.max(0, Math.round((cookie.expires - Date.now() / 1000) / 86_400)),
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite: cleanName(cookie.sameSite ?? '', 10) || null,
  }));

  const hosts = [...requestHosts];
  // A preconnect hint sends no request. It counts only if the proxy saw the connection.
  const preconnectHosts = [...new Set([...(mainDocument?.preconnect ?? []), ...pageHints].map(hostOf))]
    .filter((host) => host && !requestHosts.has(host) && (proxy.contacted.has(host) || proxy.blocked.get(host) === 'flagged'))
    .slice(0, MAX_PRECONNECT);
  const seenByPage = new Set([...hosts, ...preconnectHosts, domain]);
  return {
    domain,
    browserVersion,
    incomplete,
    finalHost: mainDocument ? hostOf(mainDocument.url) : hostOf(lastNavigation),
    redirectChain: chain,
    hstsPreload,
    https,
    headers: mainDocument?.headers ?? null,
    meta,
    cookies,
    requestHosts: hosts,
    preconnectHosts,
    blockedHosts: [...proxy.blocked].map(([host, reason]) => ({ host, reason })),
    unattributedHosts: [...new Set([...proxy.contacted, ...proxy.blocked.keys()])].filter((host) => !seenByPage.has(host)),
  };
}
