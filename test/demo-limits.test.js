// The public demo deletes old vaults and caps how many can exist. Off by default.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVaultServer, openDb } from '../server/server.js';
import { VaultClient } from '../src/client.js';
import { random } from '../src/vault-crypto.js';

async function start(options) {
  const server = createVaultServer({ db: openDb(), options });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, client: new VaultClient(`http://127.0.0.1:${server.address().port}`) };
}

test('vaults untouched past the retention time are deleted when a new vault is made', async () => {
  let t = 1_000_000;
  const { server, client } = await start({ retentionMs: 60_000, now: () => t });
  try {
    const pk = random(32);
    const old = await client.create(pk, { kind: 'passkey', initialValue: { n: 1 } });
    t += 61_000;
    await client.create(random(32), { kind: 'passkey' }); // triggers the sweep
    await assert.rejects(client.open(old.vaultId, pk), /401 unauthorized/);
  } finally { server.close(); }
});

test('a vault in use is kept', async () => {
  let t = 1_000_000;
  const { server, client } = await start({ retentionMs: 60_000, now: () => t });
  try {
    const pk = random(32);
    const s = await client.create(pk, { kind: 'passkey', initialValue: { n: 1 } });
    t += 30_000;
    const opened = await client.open(s.vaultId, pk);
    await client.save(opened, { n: 2 }); // touches updated_at
    t += 45_000;
    await client.create(random(32), { kind: 'passkey' });
    assert.deepEqual((await client.open(s.vaultId, pk)).value, { n: 2 });
  } finally { server.close(); }
});

test('past the vault cap, new vaults are refused with 503', async () => {
  const { server, client } = await start({ maxVaults: 2 });
  try {
    await client.create(random(32), { kind: 'passkey' });
    await client.create(random(32), { kind: 'passkey' });
    await assert.rejects(client.create(random(32), { kind: 'passkey' }), /503 demo_full/);
  } finally { server.close(); }
});
