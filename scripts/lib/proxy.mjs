import http from 'node:http';
import net, { isIP } from 'node:net';
import { isPublicAddress } from './address.mjs';
import { cleanHost } from './domain.mjs';

const MAX_HOSTS = 500;
const HOP_BY_HOP = new Set(['connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'upgrade', 'te', 'trailer']);

const defaultConnect = (address, port) => net.connect({ host: address, port });

/** @param {string[]} raw @param {Set<string>} drop */
function filterHeaders(raw, drop) {
  const kept = [];
  for (let i = 0; i < raw.length; i += 2) {
    if (!drop.has(raw[i].toLowerCase())) kept.push(raw[i], raw[i + 1]);
  }
  return kept;
}

/** Canonical host and port, or null. @returns {{host: string, port: number} | null} */
function parseAuthority(text) {
  const match = /^(\[[^\]]+\]|[^:/?#@[\]]+):(\d{1,5})$/.exec(text ?? '');
  if (!match) return null;
  try {
    const host = new URL(`http://${match[1]}`).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
    return host ? { host, port: Number(match[2]) } : null;
  } catch {
    return null;
  }
}

/**
 * A filtering proxy on 127.0.0.1. It resolves each host, checks every address and
 * connects to the exact address it checked.
 * @param {object} options
 * @param {(name: string) => Promise<import('./resolver.mjs').Resolution>} options.resolve
 * @param {(address: string, port: number) => net.Socket} [options.connect]
 * @param {(code: string) => void} [options.onAbort] called once if the whole scan must stop
 * @param {number} [options.connectTimeoutMs]
 * @param {number} [options.idleTimeoutMs]
 */
export async function createProxy({ resolve, connect = defaultConnect, onAbort, connectTimeoutMs = 10_000, idleTimeoutMs = 65_000 }) {
  /** @type {Set<string>} */
  const contacted = new Set();
  /** @type {Map<string, string>} */
  const blocked = new Map();
  const sockets = new Set();
  let closed = false;
  let aborted = false;

  function track(socket) {
    sockets.add(socket);
    socket.on('error', () => socket.destroy());
    socket.on('close', () => sockets.delete(socket));
    return socket;
  }

  function block(host, reason) {
    const name = cleanHost(host);
    if (blocked.size < MAX_HOSTS) blocked.set(name, reason);
    return null;
  }

  /** Returns the checked addresses for a host, or null if it is refused. */
  async function check(host, port) {
    if (port !== 80 && port !== 443) return block(host, 'port');
    if (isIP(host)) return isPublicAddress(host) ? [host] : block(host, 'private_address');
    if (host === 'localhost' || host.endsWith('.localhost')) return block(host, 'private_address');
    let result;
    try {
      result = await resolve(host);
    } catch {
      result = { status: 'unavailable' };
    }
    if (result.status === 'ok' && result.addresses.length) {
      return result.addresses.every(isPublicAddress) ? [...result.addresses] : block(host, 'private_address');
    }
    if (result.status === 'flagged') return block(host, 'flagged');
    if (result.status === 'unavailable') {
      if (!aborted && !closed) {
        aborted = true;
        onAbort?.('dns_unavailable');
      }
      return null;
    }
    return block(host, 'not_found');
  }

  function attempt(address, port) {
    return new Promise((done) => {
      let socket;
      try {
        socket = track(connect(address, port));
      } catch {
        return done(null);
      }
      const timer = setTimeout(() => socket.destroy(), connectTimeoutMs);
      const failed = () => { clearTimeout(timer); done(null); };
      socket.once('close', failed);
      socket.once('connect', () => {
        clearTimeout(timer);
        socket.off('close', failed);
        socket.setTimeout(idleTimeoutMs, () => socket.destroy());
        done(socket);
      });
    });
  }

  async function open(host, port) {
    if (closed || aborted) return null;
    const addresses = await check(host, port);
    if (!addresses) return null;
    if (contacted.size < MAX_HOSTS) contacted.add(cleanHost(host));
    for (const address of addresses) {
      if (closed || aborted) return null;
      const socket = await attempt(address, port);
      if (socket) return socket;
    }
    return null;
  }

  function parseAbsolute(url) {
    try {
      const target = new URL(url);
      if (target.protocol !== 'http:' && target.protocol !== 'ws:') return null;
      return {
        host: target.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, ''),
        port: Number(target.port || 80),
        authority: target.host,
        path: target.pathname + target.search,
      };
    } catch {
      return null;
    }
  }

  const server = http.createServer(async (request, response) => {
    request.on('error', () => {});
    response.on('error', () => {});
    // A refused or failed request drops the connection, so the browser sees a network
    // error and not a page written by the proxy.
    const drop = () => request.socket.destroy();
    try {
      const target = parseAbsolute(request.url);
      if (!target) return drop();
      const upstream = await open(target.host, target.port);
      if (!upstream) return drop();
      if (request.socket.destroyed) return upstream.destroy();
      const headers = filterHeaders(request.rawHeaders, new Set([...HOP_BY_HOP, 'host']));
      headers.push('Host', target.authority, 'Connection', 'close');
      const forward = http.request({ createConnection: () => upstream, method: request.method, path: target.path, headers });
      forward.on('error', drop);
      forward.on('response', (reply) => {
        reply.on('error', drop);
        try {
          response.writeHead(reply.statusCode ?? 502, filterHeaders(reply.rawHeaders, HOP_BY_HOP));
          reply.pipe(response);
        } catch {
          drop();
        }
      });
      response.on('close', () => upstream.destroy());
      request.pipe(forward);
    } catch {
      drop();
    }
  });

  server.on('connection', track);
  server.on('clientError', (_error, socket) => socket.destroy());

  function tunnel(client, upstream, head) {
    client.on('close', () => upstream.destroy());
    upstream.on('close', () => client.destroy());
    if (head?.length) upstream.write(head);
    client.pipe(upstream);
    upstream.pipe(client);
  }

  server.on('connect', async (request, client, head) => {
    client.on('error', () => client.destroy());
    const refuse = () => client.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    try {
      const target = parseAuthority(request.url);
      const upstream = target ? await open(target.host, target.port) : null;
      if (!upstream) return refuse();
      if (client.destroyed) return upstream.destroy();
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      tunnel(client, upstream, head);
    } catch {
      client.destroy();
    }
  });

  server.on('upgrade', async (request, client, head) => {
    client.on('error', () => client.destroy());
    try {
      const target = parseAbsolute(request.url);
      const upstream = target ? await open(target.host, target.port) : null;
      if (!upstream) return client.destroy();
      if (client.destroyed) return upstream.destroy();
      const headers = filterHeaders(request.rawHeaders, new Set(['host', 'proxy-connection', 'proxy-authorization']));
      let text = `${request.method} ${target.path} HTTP/1.1\r\nHost: ${target.authority}\r\n`;
      for (let i = 0; i < headers.length; i += 2) text += `${headers[i]}: ${headers[i + 1]}\r\n`;
      upstream.write(`${text}\r\n`, 'latin1');
      tunnel(client, upstream, head);
    } catch {
      client.destroy();
    }
  });

  await new Promise((done, fail) => {
    server.once('error', fail);
    server.listen(0, '127.0.0.1', () => done(undefined));
  });

  return {
    port: /** @type {net.AddressInfo} */ (server.address()).port,
    contacted,
    blocked,
    async close() {
      if (closed) return;
      closed = true;
      const done = new Promise((resolveClose) => server.close(() => resolveClose(undefined)));
      for (const socket of sockets) socket.destroy();
      await done;
    },
  };
}
