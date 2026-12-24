#!/usr/bin/env node
import { realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { ScanError, observe } from './lib/browser.mjs';
import { DomainError, validateDomain } from './lib/domain.mjs';
import { writeReport } from './lib/report.mjs';
import { evaluate } from './lib/rules.mjs';

const MESSAGES = {
  usage: 'Usage: node scripts/scan.mjs example.com [--out DIR] [--contact URL]',
  bad_out: 'The --out folder does not exist or is not a folder.',
  bad_contact: 'The --contact address must start with https://, http:// or mailto:.',
  report_failed: 'The scan ran, but the report file could not be written.',
  private_address: 'Refused: the site points to a private or reserved network address.',
  flagged: 'Refused: Cloudflare lists this domain as malicious.',
  port: 'Refused: the site sends visitors to a port other than 80 or 443.',
  not_found: 'Refused: the domain name could not be found.',
  dns_unavailable: 'Stopped: the Cloudflare DNS service could not be reached.',
  no_browser: 'Chrome or Edge was not found. Set CHROME_PATH to its location.',
  browser_start: 'The browser could not be started.',
  unreachable: 'The website did not answer.',
  download_or_aborted: 'The homepage did not open as a page (for example, it is a download).',
  interrupted: 'The scan was interrupted.',
  internal: 'The scan failed unexpectedly.',
  invalid_certificate: 'Incomplete: the security certificate is not valid, so the other checks were not run.',
  no_https: 'Incomplete: the secure (HTTPS) connection did not work, so the other checks were not run.',
  timeout: 'Incomplete: the page did not finish loading in time.',
  navigation_failed: 'Incomplete: the page tried to move to another address that did not open.',
  http_status: 'Incomplete: the site answered with an error page, which may not be the real homepage.',
  truncated: 'Incomplete: the page produced more data than the scan keeps.',
};

function result(status, code, rest = {}) {
  return {
    status,
    reason: code,
    message: code ? MESSAGES[code] : null,
    domain: null,
    finalHost: null,
    scannedAt: new Date().toISOString(),
    browserVersion: null,
    counts: { cookies: 0, thirdPartyHosts: 0, blockedHosts: 0, fix: 0, review: 0, good: 0 },
    findings: [],
    notChecked: ['cookies', 'third_parties', 'https', 'headers'],
    blockedHosts: [],
    preconnectHosts: [],
    unattributedHosts: [],
    reportPath: null,
    ...rest,
  };
}

/**
 * Scans one validated domain. `options` is for tests; see `observe`.
 * @param {string} domain
 * @param {Parameters<typeof observe>[1]} [options]
 */
export async function scanDomain(domain, options) {
  try {
    const data = await observe(domain, options);
    const { findings, notChecked } = evaluate(data);
    const count = (label) => findings.filter((item) => item.label === label).length;
    const thirdParty = new Set(findings.filter((item) => item.check === 'third_parties').flatMap((item) => item.items));
    return result(data.incomplete ? 'incomplete' : 'complete', data.incomplete, {
      domain,
      finalHost: data.finalHost,
      browserVersion: data.browserVersion,
      counts: {
        cookies: data.cookies.length,
        thirdPartyHosts: thirdParty.size,
        blockedHosts: data.blockedHosts.length,
        fix: count('fix'),
        review: count('review'),
        good: count('good'),
      },
      findings,
      notChecked,
      blockedHosts: data.blockedHosts,
      preconnectHosts: data.preconnectHosts,
      unattributedHosts: data.unattributedHosts,
    });
  } catch (error) {
    // Error texts can hold full addresses, so only known codes are reported.
    if (error instanceof ScanError) return result(error.status, error.code, { domain });
    return result('failed', 'internal', { domain });
  }
}

/**
 * Scans and, for complete and incomplete scans only, writes the HTML report.
 * @param {string} domain
 * @param {{out: string, contact?: string, note?: string}} report
 * @param {Parameters<typeof observe>[1]} [options] for tests; see `observe`
 */
export async function scanAndReport(domain, report, options) {
  const output = await scanDomain(domain, options);
  if (output.status !== 'complete' && output.status !== 'incomplete') return output;
  try {
    return { ...output, reportPath: writeReport(output, report) };
  } catch {
    return { ...output, status: 'failed', reason: 'report_failed', message: MESSAGES.report_failed };
  }
}

/** The contact link as it goes into the report, or null if it is not acceptable. */
export function parseContact(value) {
  if (!/^(https?:\/\/|mailto:)[\x21-\x7e]+$/i.test(value) || value.length > 500) return null;
  try {
    return new URL(value).href;
  } catch {
    return null;
  }
}

const isFolder = (folder) => {
  try {
    return statSync(folder).isDirectory();
  } catch {
    return false;
  }
};

/** Checks the command line. Returns either `output` (a refusal) or what to scan. */
function readArguments(args) {
  let parsed;
  try {
    parsed = parseArgs({ args, allowPositionals: true, strict: true, options: { out: { type: 'string' }, contact: { type: 'string' } } });
  } catch {
    return { output: result('refused', 'usage') };
  }
  const { values, positionals } = parsed;
  if (positionals.length !== 1) return { output: result('refused', 'usage') };
  let domain;
  try {
    domain = validateDomain(positionals[0]);
  } catch (error) {
    if (!(error instanceof DomainError)) throw error;
    return { output: result('refused', null, { reason: error.code, message: error.message }) };
  }
  const out = path.resolve(values.out ?? '.');
  if (values.out === '' || !isFolder(out)) return { output: result('refused', 'bad_out') };
  let contact;
  if (values.contact !== undefined) {
    contact = parseContact(values.contact);
    if (!contact) return { output: result('refused', 'bad_contact') };
  }
  return { domain, report: { out, contact } };
}

async function main(args) {
  let { output, domain, report } = readArguments(args);
  if (!output) {
    const controller = new AbortController();
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) {
      process.on(signal, () => controller.abort());
    }
    output = await scanAndReport(domain, report, { signal: controller.signal });
  }
  process.exitCode = { complete: 0, incomplete: 0, failed: 1, refused: 2 }[output.status];
  process.stdout.write(`${JSON.stringify(output, null, 2)}\n`, () => {
    // Leftover handles must not keep a finished scan running.
    setTimeout(() => process.exit(), 1000).unref();
  });
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  await main(process.argv.slice(2));
}
