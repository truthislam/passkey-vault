// The client side of the protocol. Works in the browser and in Node.
// Everything is encrypted before it is sent and decrypted after it arrives.

import {
  keysFromRootSecret, newVaultId, newDataKey, wrapDataKey, unwrapDataKey,
  encryptJson, decryptJson, b64u, random,
} from './vault-crypto.js';

export class ConflictError extends Error {
  constructor(current) {
    super('Someone else saved first.');
    this.name = 'ConflictError';
    this.current = current; // { version, value } decrypted from the server's copy
  }
}

export class VaultClient {
  constructor(baseUrl, fetchImpl = globalThis.fetch.bind(globalThis)) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.fetch = fetchImpl;
  }

  async #call(method, path, { token, body } = {}) {
    const res = await this.fetch(this.baseUrl + path, {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = res.status === 204 ? null : await res.json();
    return { status: res.status, data };
  }

  /**
   * Create a vault. `rootSecret` is 32 bytes from a passkey PRF or a passphrase.
   * Returns an open session. If `vaultId` is given (needed for the passphrase
   * path, whose salt depends on it) it is used; otherwise one is generated.
   */
  async create(rootSecret, { kind, initialValue = {}, vaultId = newVaultId() }) {
    const { kek, authToken } = await keysFromRootSecret(rootSecret);
    const dataKey = await newDataKey();
    const slotId = b64u(random(9));
    const body = {
      vaultId,
      slot: { slotId, kind, authToken, ...(await wrapDataKey(dataKey, kek, vaultId)) },
      data: await encryptJson(dataKey, initialValue, vaultId, 1),
    };
    const r = await this.#call('POST', '/v1/vaults', { body });
    if (r.status !== 201) throw new Error(`Create failed: ${r.status} ${r.data?.error}`);
    return { vaultId, slotId, authToken, dataKey, version: 1, value: initialValue };
  }

  /** Unlock a vault with the root secret of any of its slots. */
  async open(vaultId, rootSecret) {
    const { kek, authToken } = await keysFromRootSecret(rootSecret);
    const r = await this.#call('GET', `/v1/vaults/${vaultId}`, { token: authToken });
    if (r.status !== 200) throw new Error(`Open failed: ${r.status} ${r.data?.error}`);
    const dataKey = await unwrapDataKey(r.data.slot, kek, vaultId);
    const value = await decryptJson(dataKey, r.data.data, vaultId, r.data.version);
    return { vaultId, slotId: r.data.slot.slotId, authToken, dataKey, version: r.data.version, value };
  }

  /**
   * Save a new value. If another device saved first, the server answers 409
   * with its current copy. With a `merge(mine, theirs)` function the client
   * merges and retries; without one it throws ConflictError so the caller can
   * decide. It never overwrites the other device's work blindly.
   */
  async save(session, value, { merge, maxRetries = 3 } = {}) {
    let next = value;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      const version = session.version + 1;
      const r = await this.#call('PUT', `/v1/vaults/${session.vaultId}/data`, {
        token: session.authToken,
        body: { baseVersion: session.version, data: await encryptJson(session.dataKey, next, session.vaultId, version) },
      });
      if (r.status === 200) {
        Object.assign(session, { version: r.data.version, value: next });
        return session;
      }
      if (r.status !== 409) throw new Error(`Save failed: ${r.status} ${r.data?.error}`);
      const cur = r.data.current;
      const theirs = await decryptJson(session.dataKey, cur.data, session.vaultId, cur.version);
      if (!merge) throw new ConflictError({ version: cur.version, value: theirs });
      session.version = cur.version;
      next = merge(next, theirs);
    }
    throw new Error('Gave up after repeated conflicts.');
  }

  /**
   * Add another way to unlock (a second device's passkey, or a recovery
   * passphrase). The same data key is wrapped again under the new KEK. Nothing
   * is re-encrypted, however large the vault is.
   */
  async addSlot(session, rootSecret, { kind }) {
    const { kek, authToken } = await keysFromRootSecret(rootSecret);
    const slotId = b64u(random(9));
    const r = await this.#call('PUT', `/v1/vaults/${session.vaultId}/slots/${slotId}`, {
      token: session.authToken,
      body: { kind, authToken, ...(await wrapDataKey(session.dataKey, kek, session.vaultId)) },
    });
    if (r.status !== 201) throw new Error(`Add slot failed: ${r.status} ${r.data?.error}`);
    return slotId;
  }

  /** What the server actually holds. For the demo's "what the server sees" panel. */
  async raw(session) {
    return (await this.#call('GET', `/v1/vaults/${session.vaultId}`, { token: session.authToken })).data;
  }
}
