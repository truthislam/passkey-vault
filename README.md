# passkey-vault

[![tests](https://github.com/truthislam/passkey-vault/actions/workflows/test.yml/badge.svg)](https://github.com/truthislam/passkey-vault/actions/workflows/test.yml)

**Skills shown:** WebAuthn passkeys · end-to-end encryption (AES-GCM, HKDF) · Node.js · security testing

Encrypted storage where **the key comes from your passkey and the server only ever sees ciphertext.**

No passwords to leak and no key on the server. If the database is stolen, the thief gets random bytes.

Zero dependencies (Node's built-in `node:http`, `node:sqlite` and Web Crypto). 22 tests.

**Try it live: [passkey-vault.odbaweb.workers.dev](https://passkey-vault.odbaweb.workers.dev)**. It needs a browser and
passkey provider that support the WebAuthn PRF extension. Demo vaults are deleted after 24 hours unused.

```bash
npm start                    # http://localhost:8787  (browser demo)
npm test
node scripts/smoke.js <url>  # run the real client against any running copy, local or live
```

## The idea in one picture

```
 passkey ──PRF──► root secret (32 bytes)          recovery passphrase ──PBKDF2 600k──► root secret
                     │
                     ├─ HKDF "kek"  ─► KEK ──wraps──► data key ──AES-256-GCM──► your notes
                     │                 (never leaves the device)
                     └─ HKDF "auth" ─► auth token ──► server stores SHA-256(token) only
```

- **WebAuthn PRF** turns a passkey into a source of a stable 32-byte secret: same passkey, same input, same output.
  The input is a fixed, public label (`passkey-vault/prf/v1`). It is not a secret; it keeps this app's keys
  separate from any other app's.
- **HKDF, not a slow KDF, on the passkey path.** A PRF output is already 32 random bytes. HKDF extracts and
  expands it; stretching it would add cost and zero security.
- **PBKDF2-SHA256 at 600,000 iterations on the passphrase path**, the current OWASP figure. A typed passphrase
  *is* low entropy, so it gets the slow function. Same secret, different treatment, because the threat differs.
- **Two keys from one secret.** HKDF with different `info` strings gives a key-encryption key and an auth token
  that are independent. The server checks the token, so it knows you own the vault, and learns nothing about
  the key that decrypts it.
- **Wrapped-key envelopes.** The data is encrypted once with a random data key. Each device (and the recovery
  passphrase) stores its own wrapped copy of that key. Adding a laptop wraps 32 bytes; it does not re-encrypt
  a year of history.

## What the server holds

| Column | Example | Secret? |
|---|---|---|
| `vaults.ct`, `vaults.iv` | AES-GCM ciphertext | Ciphertext only |
| `vaults.version` | `7` | No |
| `slots.wrapped`, `slots.iv` | data key, wrapped by a KEK it never sees | Ciphertext only |
| `slots.auth_hash` | SHA-256 of the auth token | A hash of a 256-bit random value |

A test writes a secret, then reads the SQLite file **byte by byte** and checks that the plaintext, the auth
token, the root secret and the data key (raw and encoded) appear nowhere in it.

## Two devices, one vault: no silent overwrites

Each save sends the version it was based on. The server writes with a single compare-and-swap statement:

```sql
UPDATE vaults SET version = version + 1, ... WHERE id = ? AND version = ?
```

If another device saved first, nothing changes and the server answers **409 with its current ciphertext**.
The client decrypts it, merges, and retries. Last-write-wins would quietly delete the other device's edits,
and here the server can't merge for you, because it can't read the data. A test races 20 writers on the same
version: exactly one wins and 19 get a conflict.

## Tamper checks the client does itself

Every ciphertext carries **additional authenticated data**: the vault id, and for the data, the version.

- A server that hands back another vault's ciphertext → decryption fails.
- A server that labels an old ciphertext as a new version → decryption fails.
- A flipped bit anywhere → decryption fails.

All three have tests.

## Files

- `src/vault-crypto.js`: all the cryptography (about 120 lines, Web Crypto only, runs in browser and Node).
- `src/client.js`: create, open, save with merge, add a device.
- `server/api.js`: the API. Web-standard Request/Response over a three-method SQLite store, so one copy runs
  in both hosts below.
- `server/server.js`: the Node host (`node:http`, `node:sqlite`), plus a strict CSP for the demo page.
- `worker/worker.js`: the Cloudflare host for the live demo. One Durable Object owns a SQLite database, so writes
  are serialized and the compare-and-swap holds there too. `npx wrangler deploy` builds and deploys it.
- `public/`: the browser demo: passkey create/unlock, recovery passphrase, and a live "what the server sees" panel.

## Limits (read before using this for real)

- **A demo, not a product.** No rate limiting, no account deletion, no audit log. The live demo deletes vaults
  unused for 24 hours and holds at most 2,000; both limits have tests.
- **Removing a device is not implemented.** Real revocation also needs a new data key (rotation), because a
  removed device may have kept the old one.
- **Rollback.** A malicious server can't forge data, but it could serve an older, genuine version. A client that
  remembers the highest version it has seen can detect this; this demo does not.
- **The passkey is a key source, not a login.** The server doesn't verify WebAuthn signatures; the PRF-derived
  token is the proof of ownership. A production system would usually do both.
- **PRF support varies** by browser and passkey provider. The demo tells you if yours doesn't support it.
- **Testing:** the crypto, server and protocol are covered by the automated tests. The browser passkey flow
  (`public/app.js`) has not had an automated test yet; it needs a real or virtual authenticator.
- The 20-writer race test runs against one server process. The guarantee comes from the single `UPDATE ... WHERE
  version = ?` statement, which also holds with several server processes sharing one database.

## How this was built

Built with AI, openly. I'm not a programmer by training; the code was written by Claude (Anthropic's AI)
under my direction. The design follows the encrypted vault in NurHabits, a habit-tracking app I built. This is a
clean, standalone rebuild of that pattern, with no app code, so the security design can be read and tested on
its own.

## License

MIT
