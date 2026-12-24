import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const TEXTS = JSON.parse(readFileSync(new URL('../../references/rule-texts.json', import.meta.url), 'utf8'));
const SHOWN_ITEMS = 15;
const SECTIONS = [
  ['fix', 'Fix', '!', 'Things to change.'],
  ['review', 'Review', '?', 'Things to check with whoever looks after your website.'],
  ['good', 'Good', '✓', 'Checks with no problem found.'],
];
const CHECK_NAMES = {
  cookies: 'Cookies',
  third_parties: 'Other companies contacted',
  https: 'Secure connection (HTTPS)',
  headers: 'Security settings (headers)',
};
const INCOMPLETE_REASONS = {
  invalid_certificate: 'The security certificate of the site is not valid, so the other checks were not run.',
  no_https: 'The secure (HTTPS) connection did not work, so the other checks were not run.',
  timeout: 'The page did not finish loading in time.',
  navigation_failed: 'The page tried to move to another address that did not open.',
  http_status: 'The site answered with an error page, which may not be the page your visitors see.',
  truncated: 'The page produced more data than the scan keeps.',
};

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escape = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ENTITIES[char]);

const STYLE = `
:root { --accent: #1f4e79; --text: #1b2127; --muted: #46525e; --line: #cfd6dd; }
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: #f4f6f8; color: var(--text); font: 1rem/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; overflow-wrap: anywhere; }
main { max-width: 44rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
h1, h2, h3 { line-height: 1.25; }
h1 { margin: 0 0 .25rem; font-size: 1.6rem; color: var(--accent); }
h2 { margin: 2.5rem 0 .25rem; font-size: 1.3rem; color: var(--accent); border-bottom: 2px solid var(--accent); padding-bottom: .25rem; }
h3 { margin: .5rem 0; font-size: 1.05rem; }
h4 { margin: 1rem 0 .25rem; font-size: .95rem; }
p { margin: .5rem 0; }
ul { margin: .25rem 0; padding-left: 1.25rem; }
a { color: var(--accent); }
.muted { color: var(--muted); }
.summary { font-size: 1.15rem; font-weight: 600; margin-top: 1.25rem; }
.notice { border: 3px solid #7a4d00; background: #fff4d6; border-radius: .5rem; padding: .75rem 1rem; margin: 1.25rem 0; }
.notice h2 { margin: 0; border: 0; padding: 0; color: #5c3a00; }
.note { border: 2px dashed var(--accent); border-radius: .5rem; padding: .5rem 1rem; background: #fff; }
.card { background: #fff; border: 1px solid var(--line); border-left-width: .4rem; border-radius: .5rem; padding: .75rem 1rem; margin: .75rem 0; }
.card.fix { border-left: .4rem solid #9b1c1c; }
.card.review { border-left: .4rem dashed #7a4d00; }
.card.good { border-left: .4rem double #1d5c33; padding: .25rem 1rem; }
.card.good h3 { font-size: 1rem; }
.card.good p { margin: .25rem 0; font-size: .95rem; }
.badge { display: inline-block; border: 1px solid currentColor; border-radius: 1rem; padding: 0 .6rem; font-size: .8rem; font-weight: 700; text-transform: uppercase; letter-spacing: .03em; }
.fix .badge { color: #8a1717; background: #fdeeee; }
.review .badge { color: #6b4400; background: #fff4d6; }
.good .badge { color: #17512c; background: #e8f5ed; }
.settings { list-style: none; padding: 0; }
.settings li { border-top: 1px solid var(--line); padding-top: .25rem; margin-top: .75rem; }
.settings h4 { margin-top: .25rem; }
.items li { font-family: ui-monospace, Consolas, monospace; font-size: .9rem; }
.items li.more { font-family: inherit; }
pre { white-space: pre-wrap; background: #eef1f4; border: 1px solid var(--line); border-radius: .35rem; padding: .5rem .75rem; margin: .25rem 0; font-size: .9rem; }
@media print {
  body { background: #fff; font-size: 11pt; }
  main { max-width: none; padding: 0; }
  .card, .notice { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  .badge, .notice, pre { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
`;

const things = (count) => `${count} ${count === 1 ? 'thing' : 'things'}`;

function summarySentence(fix, review, incomplete) {
  const found = `${things(fix)} to fix and ${review} to review`;
  if (incomplete) return `This scan is incomplete: in the part that could be checked, it found ${found}.`;
  if (!fix && !review) return 'These checks found nothing to fix or review on the homepage.';
  return `This scan found ${found} on the homepage.`;
}

function itemList(finding) {
  if (!finding.items.length) return '';
  const shown = finding.items.slice(0, SHOWN_ITEMS).map((item) => `<li>${escape(item)}</li>`);
  const rest = finding.items.length - shown.length;
  if (rest > 0) shown.push(`<li class="more">and ${rest} more</li>`);
  return `<h4>Found</h4>\n<ul class="items">${shown.join('')}</ul>`;
}

function card(finding, label, symbol) {
  const badge = `<span class="badge"><span aria-hidden="true">${symbol}</span> ${label}</span>`;
  if (finding.label === 'good') {
    return `<article class="card good">\n<h3>${badge} ${escape(finding.title)}</h3>\n<p>${escape(finding.explanation)}</p>\n</article>`;
  }
  const sample = finding.sample
    ? `<h4>To pass to your web developer</h4>\n<pre><code>${escape(finding.sample)}</code></pre>`
    : '';
  return `<article class="card ${finding.label}">
${badge}
<h3>${escape(finding.title)}</h3>
<h4>What it means</h4>
<p>${escape(finding.explanation)}</p>
<h4>What to do</h4>
<p>${escape(finding.action)}</p>
${itemList(finding)}
${sample}
</article>`;
}

const missingHeader = (finding) => finding.check === 'headers' && finding.label === 'review';

/** All missing security headers in one card. */
function headerCard(findings, label, symbol) {
  const entries = findings.map((finding) => {
    const { shortName, caution } = TEXTS.findings[`${finding.id}.missing`];
    return `<li>
<h4>${escape(shortName)}</h4>
<p>${escape(finding.explanation)}${caution ? ` ${escape(caution)}` : ''}</p>
<pre><code>${escape(finding.sample)}</code></pre>
</li>`;
  });
  return `<article class="card review">
<span class="badge"><span aria-hidden="true">${symbol}</span> ${label}</span>
<h3>${settings(findings.length)}</h3>
<p>Ask your web developer or host to add ${findings.length === 1 ? 'it' : 'them'}. Each grey box is the line to pass on.</p>
<ul class="settings">
${entries.join('\n')}
</ul>
</article>`;
}

const settings = (count) => `${count} security ${count === 1 ? 'setting' : 'settings'} to add`;

/** The cards of one section, with the missing headers combined where the first one stood. */
function cardsFor(findings, label, symbol) {
  const headers = findings.filter(missingHeader);
  return findings.flatMap((finding) => {
    if (!missingHeader(finding)) return [card(finding, label, symbol)];
    return finding === headers[0] ? [headerCard(headers, label, symbol)] : [];
  });
}

/** The scan date in local time, as YYYY-MM-DD. */
function isoDay(scannedAt) {
  const date = new Date(scannedAt);
  const two = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
}

const link = (href, text) => `<a href="${escape(href)}" rel="noopener noreferrer">${escape(text)}</a>`;

/**
 * A self-contained HTML report. Every value is escaped, and only the fixed sources
 * and the contact address become links.
 * @param {object} result the JSON result of a complete or incomplete scan
 * @param {{contact?: string, note?: string}} [options] `contact` must already be validated
 */
export function renderReport(result, { contact, note } = {}) {
  const incomplete = result.status !== 'complete';
  // Counts are of cards, so that the numbers match what the reader sees.
  const headers = result.findings.filter(missingHeader).length;
  const count = (label) => result.findings.filter((finding) => finding.label === label).length
    - (label === 'review' && headers ? headers - 1 : 0);
  const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric' }).format(new Date(result.scannedAt));

  const notice = incomplete ? `<div class="notice" role="alert">
<h2>Incomplete scan</h2>
<p><strong>This is not a clean result.</strong> ${escape(INCOMPLETE_REASONS[result.reason] ?? 'The scan could not finish.')}</p>
${result.notChecked.length
    ? `<p>Not checked:</p>\n<ul>${result.notChecked.map((check) => `<li>${escape(CHECK_NAMES[check] ?? check)}</li>`).join('')}</ul>`
    : ''}
<p>The findings below may be missing items. Run the scan again, or ask your web developer to look.</p>
</div>` : '';

  const sections = SECTIONS.map(([key, label, symbol, intro]) => {
    const findings = result.findings.filter((finding) => finding.label === key);
    if (!findings.length) return '';
    const cards = cardsFor(findings, label, symbol);
    return `<section aria-labelledby="${key}">
<h2 id="${key}">${label} (${cards.length})</h2>
<p class="muted">${intro}</p>
${cards.join('\n')}
</section>`;
  }).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Privacy report for ${escape(result.domain)}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
<header>
<h1>Privacy report for ${escape(result.domain)}</h1>
<p class="muted">Scanned on ${escape(day)}${result.finalHost && result.finalHost !== result.domain ? `. The homepage ended up at ${escape(result.finalHost)}` : ''}.</p>
${note ? `<p class="note"><strong>${escape(note)}</strong></p>` : ''}
<p class="summary">${summarySentence(count('fix'), count('review'), incomplete)}</p>
${headers > 1 ? `<p class="muted">One of the things to review is a list of ${settings(headers)}.</p>` : ''}
</header>
${notice}
${sections}
<section aria-labelledby="limits">
<h2 id="limits">Limits of this report</h2>
<ul>
<li>Only the homepage was checked, in one visit, with no clicks.</li>
<li>Results can differ by country and from one visit to the next.</li>
<li>These are technical findings, not a verdict on whether the site follows any law.</li>
<li>This report is not legal advice.</li>
</ul>
</section>
<footer>
<section aria-labelledby="sources">
<h2 id="sources">Sources</h2>
<ul>${TEXTS.sources.map((source) => `<li>${link(source, TEXTS.sourceTitles[source] ?? source)}</li>`).join('')}</ul>
<p class="muted">Texts last reviewed on ${escape(TEXTS.lastReviewed)}.</p>
</section>
${contact ? `<section aria-labelledby="contact">\n<h2 id="contact">Questions about this report</h2>\n<p>${link(contact, contact.replace(/^mailto:/i, ''))}</p>\n</section>` : ''}
</footer>
</main>
</body>
</html>
`;
}

/**
 * Writes the report into an existing folder and returns its path.
 * @param {Parameters<typeof renderReport>[0]} result
 * @param {{out: string, contact?: string, note?: string}} options
 */
export function writeReport(result, { out, ...options }) {
  // `result.domain` has passed the domain validator, so it is safe in a file name.
  const file = path.resolve(out, `privacy-report-${result.domain}-${isoDay(result.scannedAt)}.html`);
  writeFileSync(file, renderReport(result, options), 'utf8');
  return file;
}
