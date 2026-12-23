/**
 * Capsule key-derivation constants — the ONE place they are written down (MIT).
 * utility/capsule-crypto.mjs (backup files, run-key documents) and utility/capsule-stream-crypto.mjs (storage capsules, `.pbenc`)
 * both take them from here, so the product has one scheme: scrypt -> AES-256-GCM. No dependencies; Node built-ins only.
 */

/** Cipher name (Node OpenSSL). */
export const CAPSULE_CIPHER = 'aes-256-gcm';

/** scrypt parameters — must stay stable for decrypt of existing capsules. */
export const CAPSULE_SCRYPT = Object.freeze({
  name: 'scrypt',
  N: 32768,
  r: 8,
  p: 1,
  keylen: 32,
  maxmem: 64 * 1024 * 1024,
});

/** Minimum passphrase length enforced before any crypto runs. */
export const CAPSULE_PASSPHRASE_MIN_LENGTH = 16;

/** Salt / IV / auth-tag sizes. */
export const CAPSULE_SALT_BYTES = 16;
export const CAPSULE_IV_BYTES = 12;
export const CAPSULE_AUTH_TAG_BYTES = 16;
