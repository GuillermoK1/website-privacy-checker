# Website Privacy Checker

An agent skill that checks what a website's homepage does before the visitor makes any consent choice, and writes a plain-language HTML report for a business owner.

Works with any agent that supports the SKILL.md format and can run commands, such as Claude Code, Codex CLI or Cursor.

## What it checks

- Cookies stored on arrival, and which known services set them
- Other companies and servers the page contacts, including connections it opens in advance (preconnect)
- Whether visitors end up on HTTPS with a valid certificate
- Five security headers: HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and frame protection

Each finding is labelled Fix, Review or Good. The tool does not decide whether a site complies with any law. Rules and known false positives: `references/rules.md`.

## Requirements

- Node.js 22 or later
- Google Chrome or Microsoft Edge (set `CHROME_PATH` if it is in an unusual place)

## Install

Copy this folder to your agent's skills folder as `website-privacy-checker` (for Claude Code, `~/.claude/skills/website-privacy-checker`), then run inside it:

```bash
npm ci --omit=dev --ignore-scripts
```

## How to use it

Ask your agent something like "Check the privacy of example.com", or run it yourself:

```bash
node scripts/scan.mjs example.com
node scripts/scan.mjs example.com --out reports --contact mailto:you@example.com
```

The script prints JSON and, for complete and incomplete scans, writes `privacy-report-<domain>-<date>.html` to the current folder or to `--out`. The report is one file with no JavaScript and no external requests.

`examples/demo-shop-report.html` and `examples/demo-shop.json` show the result for a fictional shop. Regenerate them with `npm run example` (needs `npm ci` with the development dependency).

## Privacy

Running a scan is a real visit from your machine.

- The scanned site and the third parties it loads see your public IP address, your approximate location and your browser details.
- Cloudflare sees the DNS lookups for every host contacted, because lookups go to its malware-blocking DNS service.
- The browser itself contacts some of its maker's hosts during a scan (seen: `accounts.google.com`, `clients2.google.com`, `www.google.com` and `www.gstatic.com` with Chrome; `edge.microsoft.com` and `www.bing.com` with Edge). These are listed as `unattributedHosts` and are not part of the findings.
- If you use it through an AI agent, the agent's provider sees the domain and the findings.
- Cookie values and full page addresses never appear in the output or the report. The temporary browser profile, which holds the cookies during a scan, is deleted afterwards.

## Security

Each rule has a test in `tests/`.

| Rule | Test |
|---|---|
| All browser traffic goes through the local proxy, including loopback | `scan-network.test.mjs`: "subresources, frames, workers and WebSockets cannot reach private addresses", "WebRTC sends no UDP around the proxy" |
| The proxy connects to the exact address it checked | `proxy.test.mjs`: "forwards to the checked address", "a rebinding resolver cannot move a connection to a private address" |
| Only public addresses | `units.test.mjs`: "address classifier"; `proxy.test.mjs`: "refuses private, literal, loopback and mixed answers"; `scan-network.test.mjs`: "a redirect to a private address is refused" |
| Only ports 80 and 443 | `proxy.test.mjs`: "allows only ports 80 and 443"; `scan-network.test.mjs`: "non-standard ports are refused" |
| Malware-blocking DNS only; stop if it cannot be reached | `units.test.mjs`: "resolver result types"; `scan-network.test.mjs`: "a flagged homepage is refused", "an unavailable resolver stops the scan" |
| Sandbox on, no debugging port, pipe control | `scan-lifecycle.test.mjs`: "launch is locked down, and everything is gone after success and failure" |
| Certificate errors are never ignored | `scan-network.test.mjs`: "a bad certificate is an HTTPS result and the other checks are not run"; `tls.test.mjs` |
| Scanned text is limited on entry and escaped in the report | `units.test.mjs`: "scanned strings are reduced on entry"; `scan.test.mjs`: "hostile cookie names are sanitised"; `report.test.mjs`: "hostile text in a report stays inert, loads nothing and fits 360 px" |
| No option or environment variable weakens a check | `units.test.mjs`: "command line refuses bad input with exit code 2"; `scan-lifecycle.test.mjs`: "launch is locked down..."; `tls.test.mjs` |
| Cookie values and query strings never leave the browser module | `scan.test.mjs`: "demo shop gives exactly the expected findings and leaks no values"; `report.test.mjs`: "a scan writes a report without cookie values or query strings" |
| No downloads | `scan-lifecycle.test.mjs`: "a download writes nothing" |

Run them with `npm ci` and then `npm test`. They use the installed browser and local test servers, and work offline.

## Limits

- This is not a malware sandbox. The page's code runs in your browser. The browser's own sandbox stays on and the proxy blocks private addresses, but a browser exploit remains possible. Do not scan sites you believe are malicious.
- Keep your browser up to date.
- The browser runs headless and says so, so a site or its bot protection may serve it a different page from the one visitors see.
- Homepage only, one visit, no clicks. Results can differ by country and from one visit to the next.
- The tracker list is short and self-written, so some trackers show up as unknown hosts.
- Tested on Windows 11 with Node 26, Chrome 159 and, for one demo scan, Edge 159. Not tested on macOS, Linux or Node 22.
- Not legal advice. The rules around cookies are changing, and `references/rule-texts.json` records when the texts were last reviewed.

## Author

Guillermo Kabbabe, [GK Dev Services](https://www.gkdevservices.com).

Released under the MIT License.
