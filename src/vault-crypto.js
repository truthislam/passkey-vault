// All the cryptography, in one file, using only the Web Crypto API.
// The same file runs in the browser and in Node (for the tests).
//
// Key hierarchy
//
//   root secret (32 bytes)            from a passkey (WebAuthn PRF) or a recovery passphrase (PBKDF2)
//     ├─ HKDF info "kek"  → KEK       wraps the data key. Never leaves the device.
//     └─ HKDF info "auth" → auth token  sent to the server to prove "I own this slot".
//                                     The server stores only SHA-256(token).
//   data key (random AES-256-GCM)     encrypts the vault contents. Stored only wrapped, once per slot.
//
// Because "kek" and "auth" come from HKDF with different info strings, knowing the
// auth token tells the server nothing about the KEK.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const utf8 = (s) => enc.encode(s);
export const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

export function b64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function fromB64u(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/**
 * The input the passkey's PRF is evaluated on. Public and fixed on purpose:
 * it is a domain-separation label, not a secret. Changing it changes every
 * PRF output, which would lock every user out, so it carries a version.
 */
export const PRF_INPUT = utf8('passkey-vault/prf/v1');

/**
 * PBKDF2 iterations for the passphrase path. 600,000 is the OWASP Password
 * Storage Cheat Sheet figure for PBKDF2-HMAC-SHA256. The passkey path does not
 * stretch at all: a PRF output is already 32 random bytes, and stretching
 * cannot add entropy that is already there. A typed passphrase is low entropy,
 * so it gets the slow function.
 */
export const PBKDF2_ITERATIONS = 600_000;

const HKDF_SALT = utf8('passkey-vault/hkdf/v1');

/** Derive the KEK and the auth token from a 32-byte root secret. */
export async function keysFromRootSecret(root) {
  if (!(root instanceof Uint8Array) || root.length < 32) {
    throw new Error('Root secret must be at least 32 bytes.');
  }
  const ikm = await subtle.importKey('raw', root, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const kek = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: utf8('kek') },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey'],
  );
  const auth = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: utf8('auth') }, ikm, 256,
  );
  return { kek, authToken: b64u(new Uint8Array(auth)) };
}

/**
 * Turn a recovery passphrase into a root secret. The salt is derived from the
 * vault id (random, 128-bit), so it is unique per vault and the client does not
 * need to ask the server for it before logging in.
 */
export async function rootSecretFromPassphrase(passphrase, vaultId, iterations = PBKDF2_ITERATIONS) {
  const base = await subtle.importKey('raw', utf8(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: utf8(`passkey-vault/pbkdf2/${vaultId}`), iterations }, base, 256,
  );
  return new Uint8Array(bits);
}

export const newVaultId = () => b64u(random(16));

/** A fresh data key. Extractable only so it can be wrapped for another slot. */
export const newDataKey = () =>
  subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

// Additional authenticated data ties every ciphertext to where it belongs.
// If the server hands back a ciphertext from another vault, or labels an old
// ciphertext with a new version number, decryption fails instead of silently
// showing the wrong data.
const wrapAad = (vaultId) => utf8(`wrap|${vaultId}`);
const dataAad = (vaultId, version) => utf8(`data|${vaultId}|${version}`);

export async function wrapDataKey(dataKey, kek, vaultId) {
  const iv = random(12);
  const wrapped = await subtle.wrapKey('raw', dataKey, kek, { name: 'AES-GCM', iv, additionalData: wrapAad(vaultId) });
  return { iv: b64u(iv), wrapped: b64u(new Uint8Array(wrapped)) };
}

export function unwrapDataKey(envelope, kek, vaultId) {
  return subtle.unwrapKey(
    'raw', fromB64u(envelope.wrapped), kek,
    { name: 'AES-GCM', iv: fromB64u(envelope.iv), additionalData: wrapAad(vaultId) },
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'],
  );
}

export async function encryptJson(dataKey, value, vaultId, version) {
  const iv = random(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: dataAad(vaultId, version) }, dataKey, utf8(JSON.stringify(value)),
  );
  return { iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
}

export async function decryptJson(dataKey, blob, vaultId, version) {
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64u(blob.iv), additionalData: dataAad(vaultId, version) }, dataKey, fromB64u(blob.ct),
  );
  return JSON.parse(dec.decode(pt));
}
