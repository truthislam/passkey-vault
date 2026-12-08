// Runs the real client against a running server, local or deployed.
//   node scripts/smoke.js http://127.0.0.1:8787
//   node scripts/smoke.js https://passkey-vault.<you>.workers.dev
import assert from 'node:assert/strict';
import { VaultClient, ConflictError } from '../src/client.js';
import { random, rootSecretFromPassphrase } from '../src/vault-crypto.js';

const base = process.argv[2];
if (!base) { console.error('usage: node scripts/smoke.js <base-url>'); process.exit(2); }
const client = new VaultClient(base);
const step = (s) => console.log('ok  ' + s);

const phone = random(32), laptop = random(32);
const s = await client.create(phone, { kind: 'passkey', initialValue: { note: 'smoke' } });
step('create');

const a = await client.open(s.vaultId, phone);
assert.deepEqual(a.value, { note: 'smoke' });
step('open with the same secret');

await assert.rejects(client.open(s.vaultId, random(32)), /401 unauthorized/);
step('wrong secret gets 401');

await client.addSlot(a, laptop, { kind: 'passkey' });
const b = await client.open(s.vaultId, laptop);
assert.deepEqual(b.value, { note: 'smoke' });
step('second device opens the same data');

await client.save(a, { note: 'from phone' });
await assert.rejects(client.save(b, { note: 'from laptop' }), ConflictError);
step('stale write is refused, not overwritten');

const recovery = await rootSecretFromPassphrase('correct horse battery staple', s.vaultId);
await client.addSlot(await client.open(s.vaultId, phone), recovery, { kind: 'passphrase' });
assert.deepEqual((await client.open(s.vaultId, recovery)).value, { note: 'from phone' });
step('recovery passphrase opens it');

const big = await fetch(`${base}/v1/vaults`, { method: 'POST', body: 'x'.repeat(300 * 1024) });
assert.equal(big.status, 413);
step('oversized body gets 413');

console.log('all smoke checks passed');
