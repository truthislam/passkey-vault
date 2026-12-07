import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVaultServer, openDb } from '../server/server.js';
import { VaultClient, ConflictError } from '../src/client.js';
import { random, rootSecretFromPassphrase, b64u } from '../src/vault-crypto.js';

let server, client, base, db, dir;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'vault-test-'));
  db = openDb(join(dir, 'test.db'));
  server = createVaultServer({ db });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  client = new VaultClient(base);
});
after(() => { server.close(); db.close(); rmSync(dir, { recursive: true, force: true }); });

const SECRET = 'the launch code is 0000-tango';

test('create, then open from the same passkey', async () => {
  const pk = random(32);
  const s = await client.create(pk, { kind: 'passkey', initialValue: { note: SECRET } });
  const again = await client.open(s.vaultId, pk);
  assert.deepEqual(again.value, { note: SECRET });
  assert.equal(again.version, 1);
});

test('a wrong secret gets 401, the same as a vault that does not exist', async () => {
  const s = await client.create(random(32), { kind: 'passkey' });
  await assert.rejects(client.open(s.vaultId, random(32)), /401 unauthorized/);
  await assert.rejects(client.open('no-such-vault', random(32)), /401 unauthorized/);
});

test('a second device unlocks the same data without re-encrypting it', async () => {
  const phone = random(32), laptop = random(32);
  const s = await client.create(phone, { kind: 'passkey', initialValue: { n: 1 } });
  await client.addSlot(s, laptop, { kind: 'passkey' });
  const fromLaptop = await client.open(s.vaultId, laptop);
  assert.deepEqual(fromLaptop.value, { n: 1 });
  assert.equal(fromLaptop.version, 1, 'adding a device did not touch the data');
});

test('a recovery passphrase unlocks the vault when every device is lost', async () => {
  const pk = random(32);
  const s = await client.create(pk, { kind: 'passkey', initialValue: { n: 42 } });
  const pass = 'orbit-maple-quartz-violet';
  await client.addSlot(s, await rootSecretFromPassphrase(pass, s.vaultId, 1000), { kind: 'passphrase' });
  const recovered = await client.open(s.vaultId, await rootSecretFromPassphrase(pass, s.vaultId, 1000));
  assert.deepEqual(recovered.value, { n: 42 });
});

test('a stale write gets 409 and the other device\'s edit is not lost', async () => {
  const pk = random(32);
  const s = await client.create(pk, { kind: 'passkey', initialValue: { items: ['a'] } });
  const phone = await client.open(s.vaultId, pk);
  const laptop = await client.open(s.vaultId, pk);

  await client.save(phone, { items: ['a', 'from-phone'] });
  await assert.rejects(client.save(laptop, { items: ['a', 'from-laptop'] }), (e) => {
    assert.ok(e instanceof ConflictError);
    assert.deepEqual(e.current.value, { items: ['a', 'from-phone'] });
    return true;
  });

  const union = (mine, theirs) => ({ items: [...new Set([...theirs.items, ...mine.items])] });
  await client.save(laptop, { items: ['a', 'from-laptop'] }, { merge: union });
  const final = await client.open(s.vaultId, pk);
  assert.deepEqual(final.value, { items: ['a', 'from-phone', 'from-laptop'] });
  assert.equal(final.version, 3);
});

test('20 writers racing on the same version: exactly one wins', async () => {
  const pk = random(32);
  const s = await client.create(pk, { kind: 'passkey' });
  const sessions = await Promise.all(Array.from({ length: 20 }, () => client.open(s.vaultId, pk)));
  const results = await Promise.allSettled(sessions.map((x, i) => client.save(x, { writer: i })));
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(results.filter((r) => r.reason instanceof ConflictError).length, 19);
});

test('a slot can add another slot, but a stranger cannot', async () => {
  const s = await client.create(random(32), { kind: 'passkey' });
  const stranger = { ...s, authToken: b64u(random(32)) };
  await assert.rejects(client.addSlot(stranger, random(32), { kind: 'passkey' }), /401/);
});

test('rejects oversized bodies with 413', async () => {
  const res = await fetch(`${base}/v1/vaults`, { method: 'POST', body: 'x'.repeat(300 * 1024) });
  assert.equal(res.status, 413);
});

test('the database file holds no plaintext, no auth token and no key', async () => {
  const pk = random(32);
  const s = await client.create(pk, { kind: 'passkey', initialValue: { note: SECRET } });
  await client.save(s, { note: SECRET, more: 'second secret value' });
  const rawKey = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', s.dataKey));
  db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  const file = readFileSync(join(dir, 'test.db'));
  const has = (needle) => file.includes(Buffer.from(needle));
  assert.ok(has(s.vaultId), 'sanity check: the file does contain this vault');
  assert.ok(!has(SECRET) && !has('second secret value'), 'no plaintext');
  assert.ok(!has(s.authToken), 'no auth token (only its SHA-256)');
  assert.ok(!file.includes(Buffer.from(rawKey)), 'no raw data key bytes');
  assert.ok(!has(b64u(rawKey)), 'no encoded data key');
  assert.ok(!has(b64u(pk)), 'no root secret');
});

test('static demo files are served with a strict CSP', async () => {
  const res = await fetch(`${base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal((await fetch(`${base}/../package.json`)).status, 404);
});

test('rejects oversized chunked bodies (no content-length) with 413', async () => {
  const { request } = await import('node:http');
  const status = await new Promise((resolve, reject) => {
    const req = request(`${base}/v1/vaults`, { method: 'POST' }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    for (let i = 0; i < 30; i++) req.write('x'.repeat(10 * 1024));
    req.end();
  });
  assert.equal(status, 413);
});
