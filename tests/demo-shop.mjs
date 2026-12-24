// A fictional shop with deliberate privacy problems. Used by the tests and by `npm run example`.
import { page, send } from './helpers.mjs';

export const SECRET_COOKIE = 'SECRETCOOKIEVALUE123';
export const SECRET_QUERY = 'SECRETQUERYSTRING456';

const demoShop = (request, response) => send(response, page(`
  <script>document.cookie = '_ga=${SECRET_COOKIE}; path=/; max-age=63072000';</script>
  <script src="http://www.google-analytics.com/analytics.js?id=${SECRET_QUERY}"></script>
  <img src="https://ad.doubleclick.net/pixel?u=${SECRET_QUERY}">
  <script src="http://cdn.unknown-widget.example/widget.js?k=${SECRET_QUERY}"></script>`), { 'set-cookie': `shopsession=${SECRET_COOKIE}; Path=/` });

export const demoSites = {
  'demo-shop.example': demoShop,
  'www.google-analytics.com': (_request, response) => send(response, '', { 'content-type': 'text/javascript' }),
  'ad.doubleclick.net': (_request, response) => send(response, '', { 'content-type': 'image/gif', 'set-cookie': `IDE=${SECRET_COOKIE}; Secure; SameSite=None; Max-Age=3600; Path=/` }),
  'cdn.unknown-widget.example': (_request, response) => send(response, '', { 'content-type': 'text/javascript' }),
};
