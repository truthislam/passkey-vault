// Cloudflare host for the vault API (server/api.js): the public demo.
//
// Static files (the browser demo) are served as Workers static assets.
// /v1/* goes to one Durable Object that owns a SQLite database, so writes are
// serialized and the compare-and-swap in api.js holds exactly as it does in Node.
//
// Demo limits: vaults untouched for 24 hours are deleted, and at most 2,000 exist.

import { DurableObject } from 'cloudflare:workers';
import { createApi, SCHEMA } from '../server/api.js';

const DAY = 24 * 60 * 60 * 1000;

/** Durable Object SQLite as the three-method store api.js expects. */
function doStore(storage) {
  const sql = storage.sql;
  return {
    run: (q, ...args) => sql.exec(q, ...args).rowsWritten,
    get: (q, ...args) => sql.exec(q, ...args).toArray()[0],
    tx: (fn) => storage.transactionSync(fn),
  };
}

export class VaultStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec(SCHEMA);
    this.handle = createApi(doStore(ctx.storage), { retentionMs: DAY, maxVaults: 2000 });
  }

  fetch(request) {
    return this.handle(request);
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname.startsWith('/v1/')) {
      return env.VAULT.get(env.VAULT.idFromName('demo')).fetch(request);
    }
    return env.ASSETS.fetch(request);
  },
};
