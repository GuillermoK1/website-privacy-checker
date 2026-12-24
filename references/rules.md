# How the rules work

The scan opens one homepage, clicks nothing and records what happens. `scripts/lib/rules.mjs` turns that into findings.
It never says that a site complies or does not comply with any law.

## Matching

- **First party**: a host with the same registrable domain as the input domain or the final page. Shared hosting suffixes such as `github.io` count each site separately.
- **Tracker hosts**: suffix match on whole labels. The longest matching suffix wins. Only third-party hosts are matched.
- **Tracker cookies**: exact names, or patterns where `*` stands for any text. A third-party cookie is also matched by its domain.
- **Flagged hosts**: hosts that Cloudflare's malware-blocking DNS refuses (answer `0.0.0.0` or `::` with an extended DNS error 15, 16 or 17).

## Preconnect hints

`<link rel="preconnect">`, in the page or in the page's `Link` response header, opens a connection without sending a
request, so the other company still receives the visitor's IP address. Such a host is listed in `preconnectHosts` and,
if it is a third party, in `third_parties.preconnect` (Review), only when the proxy really saw the connection and the
page sent no normal request to it. A flagged host goes under the flagged finding.

`dns-prefetch` is left out: in an ordinary browser it looks up a name without contacting the host.

## Labels

| Check | Fix | Review | Good |
| --- | --- | --- | --- |
| Cookies | known tracker | unknown, or a `review` service | none |
| Third parties | known tracker, or flagged | unknown, a `review` service, or preconnect only | none |
| HTTPS | bad certificate, no HTTPS, HTTP not redirecting | | HTTPS reached |
| Headers | | missing | present |

- Report-only CSP does not count.
- A meta CSP and a meta referrer policy count, but `frame-ancestors` only counts in a header.
- An incomplete scan gives no "good" for anything that was not fully observed. Skipped checks are listed in `notChecked`.
- A final status of 400 or higher makes the scan incomplete, because an error or bot-check page is not the real homepage.

## What each source supports

| Finding texts | Source | What it supports |
| --- | --- | --- |
| `cookies.tracker`, `cookies.service`, `third_parties.tracker` | AEPD cookie guide, section 3.2.1 | Cookies that are not exempt need consent; inaction is not consent; this covers similar technologies such as web beacons. |
| `cookies.unknown` | EDPB Cookie Banner Taskforce report, paragraphs 27-29 | Tools can list cookies but cannot check what they are for. Nothing else is taken from this report. |
| `cookies.unknown` | AEPD cookie guide, section 3.2.1 | Cookies that are not exempt need consent. |

The other texts make no legal claim and cite no source.

## Known false positives and limits

- `connect.facebook.net` serves both the Meta Pixel and the ordinary Facebook SDK (login, like and share buttons). Both are shown as "Meta Pixel or Facebook SDK" with the label Fix.
- Self-hosted or cookie-limited analytics (for example Matomo) may be exempt from consent but is still shown.
- Cookie names are matched alone, so an unrelated cookie with a name such as `_ga` or `s_cc` counts as that tracker.
- A company's own second domain (a separate CDN domain, for instance) is shown as a third party.
- Bot protection may serve a headless browser a different page from the one visitors see.
- If port 80 serves a page without redirecting, HTTPS and its certificate are not tested separately.
- Only the homepage before any click is checked. Trackers added later, or on other pages, are missed.
- A preconnect to a plain `http://` address is not visible to the proxy in Chrome, so it is not reported.
- A preconnect to a host the browser also contacts for itself is counted even if the page's own hint did not open it.
- The HTML report shows all missing headers as one Review card, so its Review count can be lower than `counts.review`.
- Server-side tracking and CNAME cloaking are not detected.

## Keeping texts current

Texts live in `rule-texts.json`, with sources and one `lastReviewed` date. The EU is still negotiating changes to
the cookie rules (the Digital Omnibus), so the texts need to be checked again before they are relied on.
