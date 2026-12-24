import https from 'node:https';
import { isIP } from 'node:net';

/**
 * @typedef {{status: 'ok', addresses: string[]} | {status: 'not_found'} | {status: 'flagged'} | {status: 'unavailable'}} Resolution
 */

const ENDPOINT = 'https://security.cloudflare-dns.com/dns-query';
// Extended DNS errors: 15 Blocked, 16 Censored, 17 Filtered.
const BLOCKED_ERROR = /EDE\((15|16|17)\)/;

/** @returns {Promise<any>} */
function queryCloudflare(name, type, timeoutMs, httpsGet) {
  return new Promise((resolve, reject) => {
    const url = `${ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
    const request = httpsGet(url, {
      headers: { accept: 'application/dns-json' },
      // Stated explicitly so that NODE_TLS_REJECT_UNAUTHORIZED cannot turn it off.
      rejectUnauthorized: true,
      signal: AbortSignal.timeout(timeoutMs),
    }, (response) => {
      let body = '';
      response.setEncoding('utf8');
      response.on('error', reject);
      response.on('data', (chunk) => {
        body += chunk;
        if (body.length > 100_000) request.destroy(new Error('reply too large'));
      });
      response.on('end', () => {
        if (response.statusCode !== 200) return reject(new Error('bad status'));
        try { resolve(JSON.parse(body)); } catch (error) { reject(error); }
      });
    });
    request.on('error', reject);
  });
}

/**
 * A resolver with a cache that lives as long as one scan. There is no fallback resolver.
 * `request` and `httpsGet` are for tests only. The endpoint itself cannot be changed.
 * @param {{request?: (name: string, type: 'A'|'AAAA') => Promise<any>, timeoutMs?: number, httpsGet?: typeof https.get}} [options]
 * @returns {(name: string) => Promise<Resolution>}
 */
export function createResolver({ request, timeoutMs = 5000, httpsGet = https.get } = {}) {
  const query = request ?? ((name, type) => queryCloudflare(name, type, timeoutMs, httpsGet));
  const cache = new Map();

  /** @returns {Promise<Resolution>} */
  async function lookup(name) {
    let replies;
    try {
      replies = await Promise.all([query(name, 'A'), query(name, 'AAAA')]);
    } catch {
      return { status: 'unavailable' };
    }
    if (!replies.every((reply) => reply && typeof reply.Status === 'number')) return { status: 'unavailable' };
    const addresses = [];
    for (const reply of replies) {
      const answers = (Array.isArray(reply.Answer) ? reply.Answer : [])
        .filter((answer) => (answer?.type === 1 || answer?.type === 28) && isIP(answer.data));
      const blocked = BLOCKED_ERROR.test([reply.Comment ?? []].flat().join(' '));
      if (blocked && answers.every((answer) => answer.data === '0.0.0.0' || answer.data === '::')) {
        return { status: 'flagged' };
      }
      addresses.push(...answers.map((answer) => answer.data));
    }
    // Any other DNS error (such as SERVFAIL) gives no addresses, so the host is not contacted.
    return addresses.length ? { status: 'ok', addresses } : { status: 'not_found' };
  }

  return (name) => {
    if (!cache.has(name)) cache.set(name, lookup(name));
    return cache.get(name);
  };
}
