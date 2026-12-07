// Browser demo. The passkey's PRF output is the root secret; see src/vault-crypto.js.
import { VaultClient, ConflictError } from '/src/client.js';
import { PRF_INPUT, random, b64u, newVaultId, rootSecretFromPassphrase } from '/src/vault-crypto.js';

const $ = (id) => document.getElementById(id);
const client = new VaultClient(location.origin);
let session = null;

const status = (msg) => { $('status').textContent = msg; };
const busy = async (msg, fn) => {
  status(msg);
  try { await fn(); } catch (e) { status(e.name === 'NotAllowedError' ? 'Cancelled.' : `Error: ${e.message}`); console.error(e); }
};

/** Create a passkey and get its PRF output (32 bytes). */
async function newPasskey() {
  const cred = await navigator.credentials.create({ publicKey: {
    // The server does not verify WebAuthn signatures in this demo: the passkey is
    // used as a KEY SOURCE, and the PRF-derived auth token is what proves ownership.
    challenge: random(32),
    rp: { name: 'Passkey Vault demo' },
    user: { id: random(16), name: 'vault-demo', displayName: 'Vault demo' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    extensions: { prf: { eval: { first: PRF_INPUT } } },
  } });
  const prf = cred.getClientExtensionResults().prf;
  if (!prf?.enabled) throw new Error('This passkey provider does not support the PRF extension.');
  // Some providers return the PRF result at creation; others only on sign-in.
  return prf.results?.first ? new Uint8Array(prf.results.first) : passkeySecret(cred.rawId);
}

/** Sign in with a passkey and get its PRF output. */
async function passkeySecret(credentialId) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: random(32),
    userVerification: 'required',
    ...(credentialId ? { allowCredentials: [{ type: 'public-key', id: credentialId }] } : {}),
    extensions: { prf: { eval: { first: PRF_INPUT } } },
  } });
  const out = cred.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error('This passkey did not return a PRF result.');
  return new Uint8Array(out);
}

/** A random recovery passphrase: 100 bits, shown once. */
function newPassphrase() {
  const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'; // no look-alikes
  const bytes = random(20);
  const chars = [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
  return chars.match(/.{5}/g).join('-');
}

async function render() {
  $('locked').hidden = !!session;
  $('unlocked').hidden = !session;
  if (!session) return;
  $('vault-id').textContent = session.vaultId;
  $('version').textContent = session.version;
  $('note').value = session.value.note ?? '';
  $('raw').textContent = JSON.stringify(await client.raw(session), null, 2);
}

$('create').onclick = () => busy('Creating passkey…', async () => {
  const secret = await newPasskey();
  const vaultId = newVaultId();
  session = await client.create(secret, { kind: 'passkey', vaultId, initialValue: { note: '' } });
  status('Deriving recovery key (600,000 PBKDF2 rounds)…');
  const pass = newPassphrase();
  await client.addSlot(session, await rootSecretFromPassphrase(pass, vaultId), { kind: 'passphrase' });
  localStorage.setItem('vaultId', vaultId);
  await render();
  status(`Vault created. Write down your recovery passphrase now, it is not shown again: ${pass}`);
});

$('unlock').onclick = () => busy('Waiting for passkey…', async () => {
  const vaultId = localStorage.getItem('vaultId');
  if (!vaultId) throw new Error('No vault on this device yet. Use the recovery passphrase.');
  session = await client.open(vaultId, await passkeySecret());
  await render();
  status('Unlocked.');
});

$('recover').onclick = () => busy('Deriving key (600,000 PBKDF2 rounds)…', async () => {
  const vaultId = $('rec-id').value.trim();
  session = await client.open(vaultId, await rootSecretFromPassphrase($('rec-pass').value.trim(), vaultId));
  localStorage.setItem('vaultId', vaultId);
  await render();
  status('Unlocked with recovery passphrase.');
});

$('save').onclick = () => busy('Encrypting…', async () => {
  try {
    await client.save(session, { note: $('note').value });
    status('Saved.');
  } catch (e) {
    if (!(e instanceof ConflictError)) throw e;
    // Simple merge for a text note: keep both versions, nothing is lost.
    const mine = $('note').value;
    await client.save(session, { note: mine }, {
      merge: (m, theirs) => ({ note: `${theirs.note}\n\n--- your unsaved edit ---\n${m.note}` }),
    });
    status('Another device saved first. Both versions were kept.');
  }
  await render();
});

$('add-device').onclick = () => busy('Creating passkey…', async () => {
  await client.addSlot(session, await newPasskey(), { kind: 'passkey' });
  localStorage.setItem('vaultId', session.vaultId);
  status('This device can now unlock the vault with its passkey.');
});

$('lock').onclick = () => { session = null; render(); status('Locked. The key is gone from memory.'); };

render();
