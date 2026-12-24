import { readFileSync } from 'node:fs';
import { getDomain } from 'tldts';

const read = (file) => JSON.parse(readFileSync(new URL(`../../references/${file}`, import.meta.url), 'utf8'));
const TRACKERS = read('trackers.json').trackers;
const TEXTS = read('rule-texts.json').findings;

const HEADER_CHECKS = [
  ['hsts', (data) => data.headers.hsts],
  ['csp', (data) => data.headers.csp || data.meta.csp],
  ['nosniff', (data) => data.headers.nosniff],
  ['referrer_policy', (data) => data.headers.referrerPolicy || data.meta.referrer],
  // A meta tag cannot set frame-ancestors, so only headers count here.
  ['frame_protection', (data) => data.headers.frameProtection],
];

const hostMatches = (host, suffix) => host === suffix || host.endsWith(`.${suffix}`);

/** The tracker whose host suffix matches best, or null. */
export function trackerForHost(host) {
  let best = null;
  let length = 0;
  for (const tracker of TRACKERS) {
    for (const suffix of tracker.hosts) {
      if (suffix.length > length && hostMatches(host, suffix)) {
        best = tracker;
        length = suffix.length;
      }
    }
  }
  return best;
}

/** Cookie name patterns are exact names, with * standing for any text. */
function nameMatches(name, pattern) {
  if (!pattern.includes('*')) return name === pattern;
  const source = pattern.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*');
  return new RegExp(`^${source}$`).test(name);
}

export function trackerForCookie(name) {
  return TRACKERS.find((tracker) => tracker.cookies.some((pattern) => nameMatches(name, pattern))) ?? null;
}

const registrable = (host) => getDomain(host, { allowPrivateDomains: true }) ?? host;

function finding(id, textKey, check, label, items, values = {}) {
  const text = TEXTS[textKey];
  const fill = (value) => value.replace(/\{(\w+)\}/g, (_, key) => values[key] ?? '');
  return {
    id,
    check,
    label,
    title: fill(text.title),
    explanation: fill(text.explanation),
    action: fill(text.action),
    items,
    ...(text.sample && label !== 'good' ? { sample: text.sample } : {}),
  };
}

/** Groups items by the tracker that matched them. */
function group(matches) {
  const groups = new Map();
  for (const { tracker, item } of matches) {
    if (!groups.has(tracker.id)) groups.set(tracker.id, { tracker, items: [] });
    groups.get(tracker.id).items.push(item);
  }
  return [...groups.values()].sort((a, b) => a.tracker.id.localeCompare(b.tracker.id));
}

function trackerFindings(check, matches) {
  return group(matches).map(({ tracker, items }) => {
    const label = tracker.label === 'review' ? 'review' : 'fix';
    const kind = label === 'fix' ? 'tracker' : 'service';
    return finding(`${check}.${kind}.${tracker.id}`, `${check}.${kind}`, check, label, items.sort(), tracker);
  });
}

/**
 * Turns scan data into findings. Pure: no input or output.
 * @param {Awaited<ReturnType<import('./browser.mjs').observe>>} data
 */
export function evaluate(data) {
  const findings = [];
  const notChecked = [];
  // "Good" needs a full observation. An error page or a broken connection gives none.
  const complete = !data.incomplete;
  const documentSeen = Boolean(data.headers) && (complete || data.incomplete === 'timeout' || data.incomplete === 'truncated');
  const first = new Set([data.domain, data.finalHost].filter(Boolean).map(registrable));
  const isThirdParty = (host) => !first.has(registrable(host));

  if (data.headers) {
    const known = [];
    const unknown = [];
    for (const cookie of data.cookies) {
      const item = `${cookie.name} (${cookie.domain})`;
      const tracker = trackerForCookie(cookie.name)
        ?? (isThirdParty(cookie.domain) ? trackerForHost(cookie.domain) : null);
      if (tracker) known.push({ tracker, item });
      else unknown.push(item);
    }
    findings.push(...trackerFindings('cookies', known));
    if (unknown.length) findings.push(finding('cookies.unknown', 'cookies.unknown', 'cookies', 'review', unknown.sort()));
    if (!data.cookies.length) {
      if (complete) findings.push(finding('cookies.none', 'cookies.none', 'cookies', 'good', []));
      else notChecked.push('cookies');
    }

    const flagged = new Set(data.blockedHosts.filter((entry) => entry.reason === 'flagged').map((entry) => entry.host));
    const thirdParties = data.requestHosts.filter(isThirdParty);
    const flaggedHosts = [...data.requestHosts, ...data.preconnectHosts].filter((host) => flagged.has(host)).sort();
    const preconnected = data.preconnectHosts.filter((host) => isThirdParty(host) && !flagged.has(host)).sort();
    if (flaggedHosts.length) {
      findings.push(finding('third_parties.flagged', 'third_parties.flagged', 'third_parties', 'fix', flaggedHosts));
    }
    const knownHosts = [];
    const unknownHosts = [];
    for (const host of thirdParties) {
      if (flagged.has(host)) continue;
      const tracker = trackerForHost(host);
      if (tracker) knownHosts.push({ tracker, item: host });
      else unknownHosts.push(host);
    }
    findings.push(...trackerFindings('third_parties', knownHosts));
    if (unknownHosts.length) {
      findings.push(finding('third_parties.unknown', 'third_parties.unknown', 'third_parties', 'review', unknownHosts.sort()));
    }
    if (preconnected.length) {
      const items = preconnected.map((host) => {
        const tracker = trackerForHost(host);
        return tracker ? `${host} (${tracker.name})` : host;
      });
      findings.push(finding('third_parties.preconnect', 'third_parties.preconnect', 'third_parties', 'review', items));
    }
    if (!thirdParties.length && !flaggedHosts.length && !preconnected.length) {
      if (complete) findings.push(finding('third_parties.none', 'third_parties.none', 'third_parties', 'good', []));
      else notChecked.push('third_parties');
    }
  } else {
    notChecked.push('cookies', 'third_parties', 'headers');
  }

  if (data.https === 'ok') {
    if (documentSeen) findings.push(finding('https.ok', 'https.ok', 'https', 'good', []));
    else notChecked.push('https');
  } else if (data.https) {
    findings.push(finding(`https.${data.https}`, `https.${data.https}`, 'https', 'fix', []));
  } else {
    notChecked.push('https');
  }

  if (data.headers) {
    for (const [name, present] of HEADER_CHECKS) {
      const id = `headers.${name}`;
      // An error page's headers say nothing reliable about the homepage.
      if (data.incomplete === 'http_status') continue;
      if (!present(data)) findings.push(finding(id, `${id}.missing`, 'headers', 'review', []));
      else if (documentSeen) findings.push(finding(id, `${id}.present`, 'headers', 'good', []));
    }
    if (data.incomplete === 'http_status') notChecked.push('headers');
  }
  return { findings, notChecked };
}
