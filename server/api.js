// The vault API: stores ciphertext and nothing else.
//
// It never receives a key that can decrypt. It holds, per vault:
//   - the encrypted contents, their IV and a version number
//   - per slot: the wrapped data key and SHA-256 of that slot's auth token
//
// Runtime-neutral: it takes a web-standard Request and returns a Response, and
// talks to SQLite through a three-method store. The same code runs in Node
// (server.js, node:sqlite) and on Cloudflare (worker.js, Durable Object SQLite).
//
// store = {
//   run(sql, ...args)  -> number of rows changed
//   get(sql, ...args)  -> first row, or undefined
//   tx(fn)             -> runs fn() in one transaction; rolls back if it throws
// }

export const MAX_BODY = 256 * 1024;
const MAX_SLOTS = 10;
const B64U = /^[A-Za-z0-9_-]+$/;
const KINDS = new Set(['passkey', 'passphrase']);

export const SCHEMA = `
  CREATE TABLE IF NOT EXISTS vaults (
    id TEXT PRIMARY KEY, version INTEGER NOT NULL, iv TEXT NOT NULL, ct TEXT NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS slots (
    vault_id TEXT NOT NULL REFERENCES vaults(id), slot_id TEXT NOT NULL, kind TEXT NOT NULL,
    auth_hash TEXT NOT NULL, iv TEXT NOT NULL, wrapped TEXT NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, slot_id));
  CREATE UNIQUE INDEX IF NOT EXISTS slots_auth ON slots (vault_id, auth_hash);
`;

export const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};

export class HttpError extends Error {
  constructor(status, code, extra = {}) { super(code); this.status = status; this.code = code; this.extra = extra; }
}

async function sha256(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function b64uField(obj, key, maxLen) {
  const v = obj?.[key];
  if (typeof v !== 'string' || !v.length || v.length > maxLen || !B64U.test(v)) {
    throw new HttpError(400, `bad_${key}`);
  }
  return v;
}

async function readJson(request) {
  if (Number(request.headers.get('content-length')) > MAX_BODY) throw new HttpError(413, 'too_large');
  const buf = await request.arrayBuffer();
  if (buf.byteLength > MAX_BODY) throw new HttpError(413, 'too_large');
  try { return JSON.parse(new TextDecoder().decode(buf)); }
  catch { throw new HttpError(400, 'bad_json'); }
}

const isUnique = (e) => /UNIQUE|PRIMARY KEY/i.test(e.message);

/**
 * Options for a public demo (both off by default):
 *   retentionMs: vaults untouched for this long are deleted when a new one is created
 *   maxVaults:   refuse new vaults past this many (503 demo_full)
 */
export function createApi(store, { retentionMs = 0, maxVaults = 0, now = Date.now } = {}) {
  async function authenticate(request, vaultId) {
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(request.headers.get('authorization') || '');
    // Same answer for "no such vault" and "wrong token": nothing to probe.
    if (!m) throw new HttpError(401, 'unauthorized');
    const slot = store.get('SELECT slot_id, kind, iv, wrapped FROM slots WHERE vault_id = ? AND auth_hash = ?',
      vaultId, await sha256(m[1]));
    if (!slot) throw new HttpError(401, 'unauthorized');
    return slot;
  }

  const current = (vaultId) => {
    const v = store.get('SELECT version, iv, ct FROM vaults WHERE id = ?', vaultId);
    return { version: v.version, data: { iv: v.iv, ct: v.ct } };
  };

  function sweep() {
    if (!retentionMs) return;
    const cutoff = now() - retentionMs;
    store.tx(() => {
      store.run('DELETE FROM slots WHERE vault_id IN (SELECT id FROM vaults WHERE updated_at < ?)', cutoff);
      store.run('DELETE FROM vaults WHERE updated_at < ?', cutoff);
    });
  }

  async function route(request, url) {
    const parts = url.pathname.split('/').filter(Boolean); // v1 vaults :id [data|slots] [:slot]
    if (parts[0] !== 'v1' || parts[1] !== 'vaults') throw new HttpError(404, 'not_found');
    const vaultId = parts[2];
    if (vaultId !== undefined && (!B64U.test(vaultId) || vaultId.length > 64)) throw new HttpError(404, 'not_found');
    const method = request.method;

    // POST /v1/vaults: create
    if (method === 'POST' && parts.length === 2) {
      const body = await readJson(request);
      sweep();
      if (maxVaults && store.get('SELECT COUNT(*) AS n FROM vaults').n >= maxVaults) {
        throw new HttpError(503, 'demo_full');
      }
      const id = b64uField(body, 'vaultId', 64);
      const slot = body.slot || {};
      if (!KINDS.has(slot.kind)) throw new HttpError(400, 'bad_kind');
      const row = {
        iv: b64uField(body.data, 'iv', 32), ct: b64uField(body.data, 'ct', MAX_BODY),
        slotId: b64uField(slot, 'slotId', 32), auth: await sha256(b64uField(slot, 'authToken', 100)),
        slotIv: b64uField(slot, 'iv', 32), wrapped: b64uField(slot, 'wrapped', 200), t: now(),
      };
      try {
        store.tx(() => {
          store.run('INSERT INTO vaults (id, version, iv, ct, updated_at) VALUES (?, 1, ?, ?, ?)', id, row.iv, row.ct, row.t);
          store.run('INSERT INTO slots (vault_id, slot_id, kind, auth_hash, iv, wrapped, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            id, row.slotId, slot.kind, row.auth, row.slotIv, row.wrapped, row.t);
        });
      } catch (e) {
        if (isUnique(e)) throw new HttpError(409, 'vault_exists');
        throw e;
      }
      return [201, { vaultId: id, version: 1 }];
    }

    // GET /v1/vaults/:id: the caller's own slot plus the ciphertext
    if (method === 'GET' && parts.length === 3) {
      const slot = await authenticate(request, vaultId);
      return [200, {
        ...current(vaultId),
        slot: { slotId: slot.slot_id, kind: slot.kind, iv: slot.iv, wrapped: slot.wrapped },
      }];
    }

    // PUT /v1/vaults/:id/data: optimistic-concurrency write
    if (method === 'PUT' && parts.length === 4 && parts[3] === 'data') {
      await authenticate(request, vaultId);
      const body = await readJson(request);
      if (!Number.isInteger(body.baseVersion) || body.baseVersion < 1) throw new HttpError(400, 'bad_baseVersion');
      // Compare-and-swap in ONE statement: the write lands only if nobody else
      // has written since the client read. Two racing writers cannot both win.
      const changed = store.run('UPDATE vaults SET version = version + 1, iv = ?, ct = ?, updated_at = ? WHERE id = ? AND version = ?',
        b64uField(body.data, 'iv', 32), b64uField(body.data, 'ct', MAX_BODY), now(), vaultId, body.baseVersion);
      if (changed === 0) {
        // Last-write-wins would silently delete the other device's edits.
        // Refuse, and send the current ciphertext so the client can merge.
        throw new HttpError(409, 'version_conflict', { current: current(vaultId) });
      }
      return [200, { version: body.baseVersion + 1 }];
    }

    // PUT /v1/vaults/:id/slots/:slotId: add a device or a recovery passphrase
    if (method === 'PUT' && parts.length === 5 && parts[3] === 'slots') {
      await authenticate(request, vaultId);
      const slotId = parts[4];
      if (!B64U.test(slotId) || slotId.length > 32) throw new HttpError(400, 'bad_slotId');
      const body = await readJson(request);
      if (!KINDS.has(body.kind)) throw new HttpError(400, 'bad_kind');
      if (store.get('SELECT COUNT(*) AS n FROM slots WHERE vault_id = ?', vaultId).n >= MAX_SLOTS) {
        throw new HttpError(409, 'too_many_slots');
      }
      const auth = await sha256(b64uField(body, 'authToken', 100));
      try {
        store.run('INSERT INTO slots (vault_id, slot_id, kind, auth_hash, iv, wrapped, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
          vaultId, slotId, body.kind, auth, b64uField(body, 'iv', 32), b64uField(body, 'wrapped', 200), now());
      } catch (e) {
        if (isUnique(e)) throw new HttpError(409, 'slot_exists');
        throw e;
      }
      return [201, { slotId }];
    }

    throw new HttpError(405, 'method_not_allowed');
  }

  const json = (status, body) => new Response(JSON.stringify(body), {
    status, headers: { ...SECURITY_HEADERS, 'content-type': 'application/json' },
  });

  return async function handle(request) {
    try {
      const [status, body] = await route(request, new URL(request.url));
      return json(status, body);
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: e.code, ...e.extra });
      console.error(e);
      return json(500, { error: 'internal' });
    }
  };
}
