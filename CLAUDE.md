# Website privacy checker (Claude Code skill)

This folder is the skill. A local Node script opens one homepage in the installed Chrome or Edge, records what happens before any consent click, and writes a plain-language report.

## Commands

- `npm test`: all tests (`node --test`), using the real installed browser and a local demo site
- `node scripts/scan.mjs example.com`: one scan. Prints JSON and writes an HTML report

## Stack

- Node 22 or later, plain ES modules (`.mjs`) with JSDoc types. No build step.
- Runtime dependencies: `puppeteer-core` and `tldts` only. Ask before adding another.

## Layout

- `scripts/scan.mjs`: command line only. Logic lives in `scripts/lib/`
- `scripts/lib/`: `domain`, `address`, `resolver`, `proxy`, `browser`, `rules`, `report`
- `references/trackers.json`: self-written tracker list. Never copy entries from DuckDuckGo, EasyList or similar lists, because of their licences
- `references/rule-texts.json`: every text shown for a finding, with sources and one `lastReviewed` date
- `references/rules.md`: how the rules work and their known false positives
- `tests/`: tests and the demo site

## Product rules

- Homepage only, opened once, with no clicks and no downloads.
- Findings are labelled Fix, Review or Good. Never state or imply that a site complies with GDPR or any other law.
- A failed or incomplete scan is never shown as a clean result.
- Cookie values and full URLs never leave `browser.mjs`: not in output, reports, logs or errors.

## Security rules (each one needs a test)

- All browser traffic goes through the local proxy. The proxy resolves the host, checks every address, and connects to the exact address it checked.
- Only public addresses, and only ports 80 and 443.
- Lookups use Cloudflare's malware-blocking DNS. If it can't be reached, stop the scan. Never fall back to other DNS.
- Never pass `--no-sandbox`, ignore certificate errors, or open a debugging port outside tests. Control the browser through a pipe.
- Scanned strings are hostile. Limit their length and characters where they enter, and escape them in the report.
- No command option or environment variable may weaken a check. Tests inject fakes through function parameters, and the address check still runs in tests.
- Never weaken or skip a security check to make a scan or a test pass.

## Test targets

Use the local demo site, `expired.badssl.com`, `malware.testcategory.com` (Cloudflare's harmless test domain) and ordinary public sites. Never a site known to be malicious. Automated tests must work offline.
