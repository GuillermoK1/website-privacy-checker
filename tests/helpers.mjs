import { X509Certificate, createHash } from 'node:crypto';
import dgram from 'node:dgram';
import { once } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import selfsigned from 'selfsigned';
import { isPublicAddress } from '../scripts/lib/address.mjs';
import { scanDomain } from '../scripts/scan.mjs';

export const PUBLIC = '93.184.216.34';
export const ok = (...addresses) => ({ status: 'ok', addresses: addresses.length ? addresses : [PUBLIC] });
export const FAST = { total: 20_000, response: 4_000, quiet: 500, settle: 3_000, connect: 2_000 };

const NAMES = [
  'demo-shop.example', 'static.demo-shop.example', 'demo-shop-upgrade.com', 'clean-page.example', 'www.google-analytics.com', 'ad.doubleclick.net',
  'cdn.unknown-widget.example', 'frame.other.example', 'worker.other.example', 'socket.other.example', 'sw.other.example',
];

let certificate;
export function testCertificate() {
  certificate ??= (async () => {
    const pems = await selfsigned.generate([{ name: 'commonName', value: 'fixture' }], {
      keySize: 2048,
      algorithm: 'sha256',
      extensions: [{ name: 'subjectAltName', altNames: NAMES.map((value) => ({ type: 2, value })) }],
    });
    const spki = new X509Certificate(pems.cert).publicKey.export({ type: 'spki', format: 'der' });
    return { key: pems.private, cert: pems.cert, pin: createHash('sha256').update(spki).digest('base64') };
  })();
  return certificate;
}

export async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

/** A server that only counts connections. It must never receive one. */
export async function createCanary() {
  const canary = { connections: 0, port: 0, close: () => new Promise((done) => server.close(done)) };
  const server = net.createServer((socket) => { canary.connections += 1; socket.destroy(); });
  canary.port = await listen(server);
  return canary;
}

export async function createUdpCanary() {
  const socket = dgram.createSocket('udp4');
  const canary = { packets: 0, port: 0, close: () => new Promise((done) => socket.close(done)) };
  socket.on('message', () => { canary.packets += 1; });
  socket.bind(0, '127.0.0.1');
  await once(socket, 'listening');
  canary.port = socket.address().port;
  return canary;
}

export function send(response, body = '', headers = {}, status = 200) {
  response.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
  response.end(body);
}

export const page = (body) => `<!doctype html><html><head><title>t</title><link rel="icon" href="data:,"></head><body>${body}</body></html>`;

/**
 * Local fixture servers behind a fake resolver and connect.
 * `sites` maps a host name to a handler (request, response, {secure}).
 */
export async function createWorld(sites, { resolve = {}, port80 = true, upgrade } = {}) {
  const { key, cert, pin } = await testCertificate();
  const canary = await createCanary();
  const connections = [];
  const lookups = [];
  const route = (secure) => (request, response) => {
    const handler = sites[(request.headers.host ?? '').replace(/:\d+$/, '')];
    if (handler) handler(request, response, { secure });
    else send(response, 'unknown host', {}, 404);
  };
  const plain = http.createServer(route(false));
  const secure = https.createServer({ key, cert }, route(true));
  if (upgrade) { plain.on('upgrade', upgrade); secure.on('upgrade', upgrade); }
  secure.on('tlsClientError', () => {});
  const httpPort = await listen(plain);
  const httpsPort = await listen(secure);
  const unused = net.createServer();
  const closedPort = await listen(unused);
  await new Promise((done) => unused.close(done));

  const world = {
    canary,
    connections,
    lookups,
    pin,
    resolve: async (name) => {
      lookups.push(name);
      const entry = resolve[name];
      if (typeof entry === 'function') return entry();
      return entry ?? (sites[name] ? ok() : { status: 'not_found' });
    },
    connect: (address, port) => {
      connections.push({ address, port });
      let target = canary.port;
      if (isPublicAddress(address)) target = port === 443 ? httpsPort : (port80 ? httpPort : closedPort);
      return net.connect(target, '127.0.0.1');
    },
    options(options = {}) {
      return {
        resolve: world.resolve,
        connect: world.connect,
        limits: { ...FAST, ...options.limits },
        extraLaunchArgs: options.trustFixture === false ? [] : [`--ignore-certificate-errors-spki-list=${pin}`],
        ...(options.hooks ?? {}),
      };
    },
    scan: (domain, options) => scanDomain(domain, world.options(options)),
    async close() {
      for (const server of [plain, secure]) {
        server.closeAllConnections();
        await new Promise((done) => server.close(done));
      }
      await canary.close();
    },
  };
  return world;
}

/** A world that is closed when the test ends. */
export async function useWorld(t, sites, options) {
  const created = await createWorld(sites, options);
  t.after(() => created.close());
  return created;
}

export const simple = (body, headers) => (_request, response) => send(response, page(body), headers);

export const summary = (result) => result.findings.map(({ id, label, items }) => ({ id, label, items }));
export const ids = (result) => result.findings.map((finding) => finding.id);
export const blockedReason = (result, host) => result.blockedHosts.find((entry) => entry.host === host)?.reason;
