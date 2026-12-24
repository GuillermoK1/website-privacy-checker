import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { parse } from 'tldts';

/** Endings that are never public websites, even where they appear in the suffix list. */
const NON_PUBLIC_ENDINGS = ['localhost', 'local', 'internal', 'arpa', 'test', 'invalid', 'example', 'onion', 'lan', 'home', 'corp', 'intranet'];
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

export class DomainError extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.name = 'DomainError';
    this.code = code;
  }
}

/**
 * Strictly validates a bare domain name typed by the user.
 * @param {unknown} input
 * @returns {string} the domain in lower-case ASCII (punycode)
 */
export function validateDomain(input) {
  const fail = (code, message) => { throw new DomainError(code, message); };
  if (typeof input !== 'string') fail('empty', 'Give a domain name, such as example.com.');
  const text = input.trim().toLowerCase();
  if (text === '') fail('empty', 'Give a domain name, such as example.com.');
  if (text.length > 253) fail('too_long', 'The domain name is too long.');
  if (text.includes('://')) fail('scheme', 'Give the domain only, without http:// or https://.');
  if (text.startsWith('[') || isIP(text)) fail('ip_address', 'IP addresses are not accepted. Give a domain name.');
  if (/[/\\?#]/.test(text)) fail('path', 'Give the domain only, without a path.');
  if (text.includes('@')) fail('username', 'Usernames are not accepted. Give the domain only.');
  if (text.includes(':')) fail('port', 'Ports are not accepted. Give the domain only.');
  if (/[\s%]/.test(text)) fail('characters', 'The domain name contains characters that are not allowed.');
  if (/[.。．｡]$/.test(text)) fail('trailing_dot', 'Remove the dot at the end of the domain.');

  const ascii = domainToASCII(text);
  if (ascii === '') fail('characters', 'This is not a valid domain name.');
  // The URL parser reads forms such as 0x7f.1 or 2130706433 as IPv4 addresses.
  if (isIP(ascii) || /(^|\.)(\d+|0x[0-9a-f]*)$/.test(ascii)) {
    fail('ip_address', 'IP addresses are not accepted. Give a domain name.');
  }
  if (ascii.endsWith('.')) fail('trailing_dot', 'Remove the dot at the end of the domain.');
  const labels = ascii.split('.');
  if (ascii.length > 253 || !labels.every((label) => LABEL.test(label))) {
    fail('characters', 'This is not a valid domain name.');
  }
  if (NON_PUBLIC_ENDINGS.includes(labels.at(-1))) fail('not_public', 'This is not a public internet domain.');
  const parsed = parse(ascii);
  if (parsed.isIp) fail('ip_address', 'IP addresses are not accepted. Give a domain name.');
  if (!parsed.isIcann || !parsed.domain) {
    fail('not_public', 'This is not a public internet domain. It needs a name and a public ending, such as example.com.');
  }
  return ascii;
}

/** Reduces a scanned host name to host name characters. @param {unknown} value */
export function cleanHost(value) {
  return String(value ?? '').toLowerCase().replace(/[^a-z0-9._\-:[\]]/g, '').replace(/\.+$/, '').slice(0, 253);
}

/** Reduces a scanned name to printable ASCII with a length cap. @param {unknown} value */
export function cleanName(value, max = 80) {
  return String(value ?? '').replace(/[^\x20-\x7e]/g, '').slice(0, max);
}
