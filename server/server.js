// Node host for the vault API (server/api.js), plus the browser demo's static files.
//
// Zero dependencies: node:http and node:sqlite (built into Node 22.5+).
// The same API runs on Cloudflare in worker/worker.js.

import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createApi, MAX_BODY, SCHEMA, SECURITY_HEADERS } from './api.js';

export function openDb(path = ':memory:') {
  const db = new DatabaseSync(path);
  db.exec(SCHEMA);
  return db;
}

/** node:sqlite as the three-method store api.js expects. */
export function nodeStore(db) {
  const cache = new Map();
  const stmt = (sql) => cache.get(sql) ?? cache.set(sql, db.prepare(sql)).get(sql);
  return {
    run: (sql, ...args) => Number(stmt(sql).run(...args).changes),
    get: (sql, ...args) => stmt(sql).get(...args),
    tx(fn) {
      db.exec('BEGIN');
      try { fn(); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
}

// Static files for the browser demo. A fixed map, so no path can escape it.
const ROOT = fileURLToPath(new URL('..', import.meta.url));
export const STATIC = {
  '/': ['public/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['public/app.js', 'text/javascript'],
  '/style.css': ['public/style.css', 'text/css'],
  '/src/vault-crypto.js': ['src/vault-crypto.js', 'text/javascript'],
  '/src/client.js': ['src/client.js', 'text/javascript'],
};

class TooLarge extends Error {}

// Read the body with a hard cap, so a huge upload is refused, not buffered.
function readBody(req) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length']) > MAX_BODY) {
      req.resume(); // discard the body, but keep the socket so the 413 reaches the client
      return reject(new TooLarge());
    }
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return; // keep draining, stop storing
      size += c.length;
      if (size > MAX_BODY) { tooLarge = true; chunks.length = 0; reject(new TooLarge()); return; }
      chunks.push(c);
    });
    req.on('end', () => { if (!tooLarge) resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}

export function createVaultServer({ db = openDb(), options } = {}) {
  const handle = createApi(nodeStore(db), options);

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const send = (status, body, headers) => { res.writeHead(status, { ...SECURITY_HEADERS, ...headers }); res.end(body); };

    if (req.method === 'GET' && STATIC[url.pathname]) {
      const [file, type] = STATIC[url.pathname];
      return send(200, readFileSync(ROOT + file), { 'content-type': type });
    }

    let body;
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD') body = await readBody(req);
    } catch (e) {
      if (e instanceof TooLarge) return send(413, JSON.stringify({ error: 'too_large' }), { 'content-type': 'application/json' });
      return send(400, JSON.stringify({ error: 'bad_request' }), { 'content-type': 'application/json' });
    }

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    headers.delete('content-length'); // the body is already read and capped
    const response = await handle(new Request(url, { method: req.method, headers, body }));
    send(response.status, Buffer.from(await response.arrayBuffer()), Object.fromEntries(response.headers));
  });
}

// `node server/server.js` → http://localhost:8787
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = Number(process.env.PORT || 8787);
  const db = openDb(process.env.DB_PATH || 'vault.db');
  createVaultServer({ db }).listen(port, '127.0.0.1', () => console.log(`Vault demo on http://localhost:${port}`));
}
