import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  keysFromRootSecret, rootSecretFromPassphrase, newDataKey, wrapDataKey, unwrapDataKey,
  encryptJson, decryptJson, random, PBKDF2_ITERATIONS,
} from '../src/vault-crypto.js';

const V = 'vault-A';

test('same root secret gives the same keys; KEK and auth token are independent', async () => {
  const root = random(32);
  const a = await keysFromRootSecret(root);
  const b = await keysFromRootSecret(root);
  assert.equal(a.authToken, b.authToken);
  const dk = await newDataKey();
  const env = await wrapDataKey(dk, a.kek, V);
  await unwrapDataKey(env, b.kek, V); // b's KEK opens a's envelope
  assert.equal(a.kek.extractable, false, 'KEK can never be exported');
});

test('rejects a short root secret', async () => {
  await assert.rejects(keysFromRootSecret(random(16)));
});

test('encrypt then decrypt round-trips', async () => {
  const dk = await newDataKey();
  const blob = await encryptJson(dk, { note: 'hello' }, V, 3);
  assert.deepEqual(await decryptJson(dk, blob, V, 3), { note: 'hello' });
});

test('the wrong root secret cannot unwrap the data key', async () => {
  const dk = await newDataKey();
  const env = await wrapDataKey(dk, (await keysFromRootSecret(random(32))).kek, V);
  await assert.rejects(unwrapDataKey(env, (await keysFromRootSecret(random(32))).kek, V));
});

test('a ciphertext moved to another vault fails to decrypt', async () => {
  const dk = await newDataKey();
  const blob = await encryptJson(dk, { a: 1 }, V, 1);
  await assert.rejects(decryptJson(dk, blob, 'vault-B', 1));
});

test('an old ciphertext relabelled with a new version fails to decrypt', async () => {
  const dk = await newDataKey();
  const blob = await encryptJson(dk, { a: 1 }, V, 1);
  await assert.rejects(decryptJson(dk, blob, V, 2));
});

test('a single flipped bit is detected', async () => {
  const dk = await newDataKey();
  const blob = await encryptJson(dk, { a: 1 }, V, 1);
  const c = blob.ct;
  const flipped = { ...blob, ct: (c[0] === 'A' ? 'B' : 'A') + c.slice(1) };
  await assert.rejects(decryptJson(dk, flipped, V, 1));
});

test('passphrase path: PBKDF2 at 600,000 iterations, salted per vault', async () => {
  assert.equal(PBKDF2_ITERATIONS, 600_000);
  const a = await rootSecretFromPassphrase('correct horse', 'v1', 1000);
  const b = await rootSecretFromPassphrase('correct horse', 'v2', 1000);
  assert.equal(a.length, 32);
  assert.notDeepEqual(a, b, 'same passphrase, different vault, different secret');
});
