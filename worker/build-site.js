// Copies the browser demo into .site/ for Cloudflare static assets.
// Only the files the Node server serves (server/server.js STATIC), nothing else.
import { cpSync, mkdirSync, writeFileSync } from 'node:fs';
import { SECURITY_HEADERS } from '../server/api.js';
import { STATIC } from '../server/server.js';

const OUT = new URL('../.site/', import.meta.url);
// Overwrite in place rather than deleting the folder: on Windows a running
// `wrangler dev` can hold the folder open, and deleting it then fails (EPERM).
// If a file is ever removed from STATIC, delete .site by hand once.
mkdirSync(OUT, { recursive: true });
for (const [route, [file]] of Object.entries(STATIC)) {
  const dest = new URL('.' + (route === '/' ? '/index.html' : route), OUT);
  mkdirSync(new URL('.', dest), { recursive: true });
  cpSync(new URL('../' + file, import.meta.url), dest);
}
const headers = Object.entries(SECURITY_HEADERS).map(([k, v]) => `  ${k}: ${v}`).join('\n');
writeFileSync(new URL('_headers', OUT), `/*\n${headers}\n`);
console.log('built .site/');
