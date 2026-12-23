/**
 * Sealed box shared by the enclave and the client (node:crypto only).
 *
 * HPKE-like single-shot seal to a recipient X25519 key:
 *   sender ephemeral X25519 keypair (enc) -> ECDH with recipient key
 *   -> HKDF-SHA256(info = label || enc || recipientPublicKey || session nonce) -> AES-256-GCM key + IV
 *   AAD = the same info, so a ciphertext only opens for this enclave key and this attested session.
 * Wire format: base64url `enc` (32-byte raw X25519 key) and `ciphertext` (ciphertext || 16-byte tag).
 */
import { createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, timingSafeEqual } from 'node:crypto';

export const SUITE = 'X25519-HKDF-SHA256-AES256GCM';
const LABEL = Buffer.from('portabase-sealed-box-v1');
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

const fail = code => { throw Object.assign(new Error(code), { code }); };

export const sha256Hex = data => createHash('sha256').update(data).digest('hex');

export function rawPublicKey(publicKey) {
  return Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
}

function importPublicKey(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== KEY_BYTES) fail('invalid_public_key');
  return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: raw.toString('base64url') }, format: 'jwk' });
}

/** Ephemeral recipient keypair. The private KeyObject never leaves this process. */
export function generateRecipient() {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  const raw = rawPublicKey(publicKey);
  return { privateKey, publicKey: raw, publicKeyHash: sha256Hex(raw) };
}

function lengthPrefixed(part) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(part.length);
  return Buffer.concat([length, part]);
}

export function sealInfo(enc, recipientPublicKey, nonce) {
  return Buffer.concat([LABEL, lengthPrefixed(enc), lengthPrefixed(recipientPublicKey), lengthPrefixed(Buffer.from(nonce, 'utf8'))]);
}

function deriveKey(privateKey, peerRaw, info) {
  const shared = diffieHellman({ privateKey, publicKey: importPublicKey(peerRaw) });
  try {
    if (timingSafeEqual(shared, Buffer.alloc(shared.length))) fail('invalid_public_key');
    const okm = Buffer.from(hkdfSync('sha256', shared, Buffer.alloc(0), info, KEY_BYTES + IV_BYTES));
    return { key: okm.subarray(0, KEY_BYTES), iv: okm.subarray(KEY_BYTES), okm };
  } finally {
    shared.fill(0);
  }
}

/** Seal `plaintext` (Buffer) to the enclave's raw X25519 key for this session nonce. */
export function seal(plaintext, recipientPublicKey, nonce) {
  if (!Buffer.isBuffer(plaintext)) fail('invalid_plaintext');
  if (typeof nonce !== 'string' || !nonce) fail('invalid_nonce');
  const ephemeral = generateKeyPairSync('x25519');
  const enc = rawPublicKey(ephemeral.publicKey);
  const info = sealInfo(enc, recipientPublicKey, nonce);
  const { key, iv, okm } = deriveKey(ephemeral.privateKey, recipientPublicKey, info);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(info);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    return { enc: enc.toString('base64url'), ciphertext: ciphertext.toString('base64url') };
  } finally {
    okm.fill(0);
  }
}

/** Open a sealed box. Returns a Buffer the caller must zero after use. */
export function open({ enc, ciphertext }, recipient, nonce) {
  if (typeof enc !== 'string' || typeof ciphertext !== 'string' || typeof nonce !== 'string') fail('invalid_sealed_box');
  const encRaw = Buffer.from(enc, 'base64url');
  const sealed = Buffer.from(ciphertext, 'base64url');
  if (encRaw.length !== KEY_BYTES || sealed.length <= TAG_BYTES) fail('invalid_sealed_box');
  const info = sealInfo(encRaw, recipient.publicKey, nonce);
  const { key, iv, okm } = deriveKey(recipient.privateKey, encRaw, info);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(info);
    decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
    const head = decipher.update(sealed.subarray(0, sealed.length - TAG_BYTES));
    try {
      const tail = decipher.final();
      const plaintext = Buffer.concat([head, tail]);
      head.fill(0);
      tail.fill(0);
      return plaintext;
    } catch {
      head.fill(0);
      fail('sealed_box_open_failed');
    }
  } finally {
    okm.fill(0);
  }
}

/** Receipt the enclave attests to after accepting a box: sha256 hex of the raw `enc`. */
export const receiptFor = enc => sha256Hex(Buffer.from(enc, 'base64url'));
