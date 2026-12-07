// The server: stores ciphertext and nothing else.
//
// It never receives a key that can decrypt. It holds, per vault:
//   - the encrypted contents, their IV and a version number
//   - per slot: the wrapped data key and SHA-256 of that slot's auth token
//
// Zero dependencies: node:http and node:sqlite (built into Node 22.5+).

import http from 'node:http';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const MAX_BODY = 256 * 1024;
const MAX_SLOTS = 10;
const B64U = /^[A-Za-z0-9_-]+$/;
const KINDS = new Set(['passkey', 'passphrase']);

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

class HttpError extends Error {
  constructor(status, code, extra = {}) { super(code); this.status = status; this.code = code; this.extra = extra; }
}

function b64uField(obj, key, maxLen) {
  const v = obj?.[key];
  if (typeof v !== 'string' || !v.length || v.length > maxLen || !B64U.test(v)) {
    throw new HttpError(400, `bad_${key}`);
  }
  return v;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length']) > MAX_BODY) {
      req.resume(); // discard the body, but keep the socket so the 413 reaches the client
      return reject(new HttpError(413, 'too_large'));
    }
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return; // keep draining, stop storing
      size += c.length;
      if (size > MAX_BODY) { tooLarge = true; chunks.length = 0; reject(new HttpError(413, 'too_large')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) return;
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new HttpError(400, 'bad_json')); }
    });
    req.on('error', reject);
  });
}

export function openDb(path = ':memory:') {
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE IF NOT EXISTS vaults (
      id TEXT PRIMARY KEY, version INTEGER NOT NULL, iv TEXT NOT NULL, ct TEXT NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS slots (
      vault_id TEXT NOT NULL REFERENCES vaults(id), slot_id TEXT NOT NULL, kind TEXT NOT NULL,
      auth_hash TEXT NOT NULL, iv TEXT NOT NULL, wrapped TEXT NOT NULL, created_at INTEGER NOT NULL,
      PRIMARY KEY (vault_id, slot_id));
    CREATE UNIQUE INDEX IF NOT EXISTS slots_auth ON slots (vault_id, auth_hash);
  `);
  return db;
}

// Static files for the browser demo. A fixed map, so no path can escape it.
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const STATIC = {
  '/': ['public/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['public/app.js', 'text/javascript'],
  '/style.css': ['public/style.css', 'text/css'],
  '/src/vault-crypto.js': ['src/vault-crypto.js', 'text/javascript'],
  '/src/client.js': ['src/client.js', 'text/javascript'],
};
const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};

export function createVaultServer({ db = openDb() } = {}) {
  const q = {
    insertVault: db.prepare('INSERT INTO vaults (id, version, iv, ct, updated_at) VALUES (?, 1, ?, ?, ?)'),
    insertSlot: db.prepare('INSERT INTO slots (vault_id, slot_id, kind, auth_hash, iv, wrapped, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'),
    slotByAuth: db.prepare('SELECT slot_id, kind, iv, wrapped FROM slots WHERE vault_id = ? AND auth_hash = ?'),
    vault: db.prepare('SELECT version, iv, ct FROM vaults WHERE id = ?'),
    countSlots: db.prepare('SELECT COUNT(*) AS n FROM slots WHERE vault_id = ?'),
    // Compare-and-swap in ONE statement: the write lands only if nobody else
    // has written since the client read. Two racing writers cannot both win.
    cas: db.prepare('UPDATE vaults SET version = version + 1, iv = ?, ct = ?, updated_at = ? WHERE id = ? AND version = ?'),
  };

  function authenticate(req, vaultId) {
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
    // Same answer for "no such vault" and "wrong token": nothing to probe.
    if (!m) throw new HttpError(401, 'unauthorized');
    const slot = q.slotByAuth.get(vaultId, sha256(m[1]));
    if (!slot) throw new HttpError(401, 'unauthorized');
    return slot;
  }

  const current = (vaultId) => {
    const v = q.vault.get(vaultId);
    return { version: v.version, data: { iv: v.iv, ct: v.ct } };
  };

  async function route(req, url) {
    const parts = url.pathname.split('/').filter(Boolean); // v1 vaults :id [data|slots] [:slot]
    if (parts[0] !== 'v1' || parts[1] !== 'vaults') throw new HttpError(404, 'not_found');
    const vaultId = parts[2];
    if (vaultId !== undefined && (!B64U.test(vaultId) || vaultId.length > 64)) throw new HttpError(404, 'not_found');

    // POST /v1/vaults: create
    if (req.method === 'POST' && parts.length === 2) {
      const body = await readJson(req);
      const id = b64uField(body, 'vaultId', 64);
      const slot = body.slot || {};
      const now = Date.now();
      if (!KINDS.has(slot.kind)) throw new HttpError(400, 'bad_kind');
      try {
        db.exec('BEGIN');
        q.insertVault.run(id, b64uField(body.data, 'iv', 32), b64uField(body.data, 'ct', MAX_BODY), now);
        q.insertSlot.run(id, b64uField(slot, 'slotId', 32), slot.kind, sha256(b64uField(slot, 'authToken', 100)),
          b64uField(slot, 'iv', 32), b64uField(slot, 'wrapped', 200), now);
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        if (/UNIQUE|PRIMARY KEY/i.test(e.message)) throw new HttpError(409, 'vault_exists');
        throw e;
      }
      return [201, { vaultId: id, version: 1 }];
    }

    // GET /v1/vaults/:id: the caller's own slot plus the ciphertext
    if (req.method === 'GET' && parts.length === 3) {
      const slot = authenticate(req, vaultId);
      return [200, {
        ...current(vaultId),
        slot: { slotId: slot.slot_id, kind: slot.kind, iv: slot.iv, wrapped: slot.wrapped },
      }];
    }

    // PUT /v1/vaults/:id/data: optimistic-concurrency write
    if (req.method === 'PUT' && parts.length === 4 && parts[3] === 'data') {
      authenticate(req, vaultId);
      const body = await readJson(req);
      if (!Number.isInteger(body.baseVersion) || body.baseVersion < 1) throw new HttpError(400, 'bad_baseVersion');
      const r = q.cas.run(b64uField(body.data, 'iv', 32), b64uField(body.data, 'ct', MAX_BODY), Date.now(), vaultId, body.baseVersion);
      if (r.changes === 0) {
        // Last-write-wins would silently delete the other device's edits.
        // Refuse, and send the current ciphertext so the client can merge.
        throw new HttpError(409, 'version_conflict', { current: current(vaultId) });
      }
      return [200, { version: body.baseVersion + 1 }];
    }

    // PUT /v1/vaults/:id/slots/:slotId: add a device or a recovery passphrase
    if (req.method === 'PUT' && parts.length === 5 && parts[3] === 'slots') {
      authenticate(req, vaultId);
      const slotId = parts[4];
      if (!B64U.test(slotId) || slotId.length > 32) throw new HttpError(400, 'bad_slotId');
      const body = await readJson(req);
      if (!KINDS.has(body.kind)) throw new HttpError(400, 'bad_kind');
      if (q.countSlots.get(vaultId).n >= MAX_SLOTS) throw new HttpError(409, 'too_many_slots');
      try {
        q.insertSlot.run(vaultId, slotId, body.kind, sha256(b64uField(body, 'authToken', 100)),
          b64uField(body, 'iv', 32), b64uField(body, 'wrapped', 200), Date.now());
      } catch (e) {
        if (/UNIQUE|PRIMARY KEY/i.test(e.message)) throw new HttpError(409, 'slot_exists');
        throw e;
      }
      return [201, { slotId }];
    }

    throw new HttpError(405, 'method_not_allowed');
  }

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, { ...SECURITY_HEADERS, 'content-type': type });
      res.end(type === 'application/json' ? JSON.stringify(body) : body);
    };
    if (req.method === 'GET' && STATIC[url.pathname]) {
      const [file, type] = STATIC[url.pathname];
      return send(200, readFileSync(ROOT + file), type);
    }
    try {
      const [status, body] = await route(req, url);
      send(status, body);
    } catch (e) {
      if (e instanceof HttpError) return send(e.status, { error: e.code, ...e.extra });
      console.error(e);
      send(500, { error: 'internal' });
    }
  });
}

// `node server/server.js` → http://localhost:8787
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = Number(process.env.PORT || 8787);
  const db = openDb(process.env.DB_PATH || 'vault.db');
  createVaultServer({ db }).listen(port, '127.0.0.1', () => console.log(`Vault demo on http://localhost:${port}`));
}
