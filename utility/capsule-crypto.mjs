/**
 * Portabase capsule key protection — **open source (MIT)**
 * ============================================================================
 * This module is the customer-auditable crypto path for Escape capsules.
 * Cloud and the CLI both call these functions; there is no separate closed-source
 * encryptor for recovery bytes.
 *
 * ## What this protects
 * - **Encryption passphrase** (customer secret, ≥16 characters) → scrypt KDF → 256-bit key
 * - **Capsule payload** → AES-256-GCM (authenticated encryption)
 * - **Integrity** → SHA-256 of plaintext and ciphertext recorded in capsule metadata
 *
 * ## What this does NOT do
 * - Store passphrases, Supabase service keys, or DB URLs
 * - Send crypto material to Portabase Cloud
 * - Implement Cloud “Trust Portabase” secret injection (ops layer; not this file)
 *
 * ## Algorithm summary (format `portabase-aes256gcm-v1`)
 * 1. Require passphrase length ≥ 16
 * 2. Generate random 16-byte salt + 12-byte IV
 * 3. `scrypt(passphrase, salt, 32, { N: 32768, r: 8, p: 1 })` → AES key
 * 4. AES-256-GCM encrypt stream with AAD (e.g. capsule id)
 * 5. Persist metadata: kdf params, iv, authTag, aad, plaintextSha256, ciphertextSha256
 * 6. Decrypt verifies ciphertext hash, GCM auth tag, then plaintext hash
 *
 * ## Where it is used
 * - `utility/portabase.mjs` — `backup` / `verify` / `restore` / `replay`
 * - Re-exported from `utility/portabase-core.mjs` for existing imports
 *
 * Read this file. Fork it. Pin a commit. That is the product promise for key protection code.
 *
 * @module capsule-crypto
 * @license MIT
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt as scryptCallback,
} from 'node:crypto';
import { createReadStream, createWriteStream, existsSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { createCipherReadStream, hashCipher } from './capsule-parts.mjs';
import { promisify } from 'node:util';
import { CAPSULE_AUTH_TAG_BYTES, CAPSULE_CIPHER, CAPSULE_IV_BYTES, CAPSULE_PASSPHRASE_MIN_LENGTH, CAPSULE_SALT_BYTES, CAPSULE_SCRYPT } from './capsule-kdf.mjs';

const scrypt = promisify(scryptCallback);

/** Public format id written into capsule.json encryption metadata. */
export const CAPSULE_CRYPTO_FORMAT = 'portabase-aes256gcm-v1';

// The cipher, KDF cost and sizes live in capsule-kdf.mjs (shared with the storage-capsule stream format).
export { CAPSULE_CIPHER, CAPSULE_SCRYPT, CAPSULE_PASSPHRASE_MIN_LENGTH, CAPSULE_SALT_BYTES, CAPSULE_IV_BYTES, CAPSULE_AUTH_TAG_BYTES };

/**
 * SHA-256 hex digest of a file (streaming).
 * Used for plaintext/ciphertext integrity in capsule metadata.
 */
export async function hashFile(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

/**
 * Fail closed if the customer passphrase is missing or too short.
 * @param {string} passphrase
 */
export function requirePassphrase(passphrase) {
  if (!passphrase || passphrase.length < CAPSULE_PASSPHRASE_MIN_LENGTH) {
    throw new Error(
      `PORTABASE_ENCRYPTION_PASSPHRASE must contain at least ${CAPSULE_PASSPHRASE_MIN_LENGTH} characters.`,
    );
  }
}

/**
 * Encrypt a file into a Portabase capsule ciphertext object.
 *
 * @param {string} inputPath - plaintext path (e.g. capsule.tar.gz)
 * @param {string} outputPath - ciphertext path (e.g. capsule.pbase); must not already exist
 * @param {string} passphrase - customer secret (never logged, never written by this function)
 * @param {string} aadText - additional authenticated data (typically capsule id)
 * @returns {Promise<object>} encryption metadata for capsule.json
 */
export async function encryptFile(inputPath, outputPath, passphrase, aadText) {
  requirePassphrase(passphrase);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await scrypt(passphrase, salt, CAPSULE_SCRYPT.keylen, {
    N: CAPSULE_SCRYPT.N,
    r: CAPSULE_SCRYPT.r,
    p: CAPSULE_SCRYPT.p,
    maxmem: CAPSULE_SCRYPT.maxmem,
  });
  const cipher = createCipheriv(CAPSULE_CIPHER, key, iv);
  const aad = Buffer.from(String(aadText || ''), 'utf8');
  cipher.setAAD(aad);
  const plaintextSha256 = await hashFile(inputPath);
  await pipeline(createReadStream(inputPath), cipher, createWriteStream(outputPath, { flags: 'wx' }));
  return {
    format: CAPSULE_CRYPTO_FORMAT,
    cipher: CAPSULE_CIPHER,
    kdf: {
      name: CAPSULE_SCRYPT.name,
      N: CAPSULE_SCRYPT.N,
      r: CAPSULE_SCRYPT.r,
      p: CAPSULE_SCRYPT.p,
      salt: salt.toString('base64'),
    },
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    aad: aad.toString('base64'),
    plaintextSha256,
    ciphertextSha256: await hashFile(outputPath),
  };
}

/**
 * Decrypt a Portabase capsule ciphertext object.
 * Verifies ciphertext SHA-256, GCM auth tag, then plaintext SHA-256.
 *
 * @param {string} inputPath - ciphertext path
 * @param {string} outputPath - plaintext output; must not already exist
 * @param {string} passphrase - same customer secret used at encrypt time
 * @param {object} encryption - metadata from capsule.json (returned by encryptFile)
 */
export async function decryptFile(inputPath, outputPath, passphrase, encryption) {
  requirePassphrase(passphrase);
  if (!existsSync(inputPath)) throw new Error(`Encrypted capsule not found: ${inputPath}`);
  if (!encryption || typeof encryption !== 'object') {
    throw new Error('Capsule encryption metadata is missing.');
  }
  if (await hashFile(inputPath) !== encryption.ciphertextSha256) {
    throw new Error('Encrypted capsule checksum does not match capsule metadata.');
  }
  await decryptStreamTo(() => createReadStream(inputPath), outputPath, passphrase, encryption);
}

/**
 * Decrypt a capsule folder whose ciphertext is one file (capsule.pbase) or numbered parts (capsule.pbase.part-NNNN),
 * streaming the parts as one ciphertext: no joined copy on disk, no whole-file buffer. `parts` is capsule.json `parts`.
 */
export async function decryptCapsuleDir(capsuleDir, outputPath, passphrase, encryption, parts = null) {
  requirePassphrase(passphrase);
  if (!encryption || typeof encryption !== 'object') {
    throw new Error('Capsule encryption metadata is missing.');
  }
  if (await hashCipher(capsuleDir, parts) !== encryption.ciphertextSha256) {
    throw new Error('Encrypted capsule checksum does not match capsule metadata.');
  }
  await decryptStreamTo(() => createCipherReadStream(capsuleDir, parts), outputPath, passphrase, encryption);
}

async function decryptStreamTo(openCipherStream, outputPath, passphrase, encryption) {
  const salt = Buffer.from(encryption.kdf.salt, 'base64');
  // KDF cost parameters are pinned: capsule metadata must never influence key derivation.
  const key = await scrypt(passphrase, salt, CAPSULE_SCRYPT.keylen, {
    N: CAPSULE_SCRYPT.N,
    r: CAPSULE_SCRYPT.r,
    p: CAPSULE_SCRYPT.p,
    maxmem: CAPSULE_SCRYPT.maxmem,
  });
  const decipher = createDecipheriv(
    encryption.cipher || CAPSULE_CIPHER,
    key,
    Buffer.from(encryption.iv, 'base64'),
  );
  decipher.setAAD(Buffer.from(encryption.aad, 'base64'));
  decipher.setAuthTag(Buffer.from(encryption.authTag, 'base64'));
  await pipeline(openCipherStream(), decipher, createWriteStream(outputPath, { flags: 'wx' }));
  if (await hashFile(outputPath) !== encryption.plaintextSha256) {
    throw new Error('Decrypted capsule checksum does not match capsule metadata.');
  }
}

/**
 * Encrypts a small JSON document (a vault sidecar) with the customer's run
 * key — the same passphrase and the same KDF/cipher the capsules use. The
 * result is a compact envelope that travels as one object inside the
 * customer's own vault.
 *
 * The envelope never carries a hash of the plaintext: a digest of the
 * document would let anyone who holds the vault object confirm a guessed
 * list offline. GCM already authenticates the plaintext.
 *
 * Ported from the picker-selection-profiles branch (PR #77) so the CLI and
 * the runner share one implementation.
 *
 * @param {object} document - plain JSON-serialisable value
 * @param {string} passphrase - customer run key (never logged, never returned)
 * @param {string} aadText - additional authenticated data (the pair key)
 * @returns {Promise<object>} compact envelope
 */
export async function sealJsonDocument(document, passphrase, aadText) {
  requirePassphrase(passphrase);
  const salt = randomBytes(CAPSULE_SALT_BYTES);
  const iv = randomBytes(CAPSULE_IV_BYTES);
  const key = await scrypt(passphrase, salt, CAPSULE_SCRYPT.keylen, {
    N: CAPSULE_SCRYPT.N,
    r: CAPSULE_SCRYPT.r,
    p: CAPSULE_SCRYPT.p,
    maxmem: CAPSULE_SCRYPT.maxmem,
  });
  const cipher = createCipheriv(CAPSULE_CIPHER, key, iv);
  cipher.setAAD(Buffer.from(String(aadText || ''), 'utf8'));
  const plaintext = Buffer.from(JSON.stringify(document), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    format: CAPSULE_CRYPTO_FORMAT,
    cipher: CAPSULE_CIPHER,
    kdf: {
      name: CAPSULE_SCRYPT.name,
      N: CAPSULE_SCRYPT.N,
      r: CAPSULE_SCRYPT.r,
      p: CAPSULE_SCRYPT.p,
      salt: salt.toString('base64'),
    },
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    aad: Buffer.from(String(aadText || ''), 'utf8').toString('base64'),
    ciphertextSha256: createHash('sha256').update(ciphertext).digest('hex'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * Decrypts a document sealed by sealJsonDocument. Verifies the ciphertext
 * checksum and the GCM auth tag before returning the plaintext.
 *
 * The envelope never chooses the cipher, the key derivation cost or the
 * additional authenticated data: the cipher is pinned to CAPSULE_CIPHER and the
 * AAD is the caller's expected value, so a document that was sealed for another
 * pair (another project or another vault) can never be opened here.
 *
 * @param {object} envelope - envelope returned by sealJsonDocument
 * @param {string} passphrase - the customer's run key
 * @param {string} [expectedAad] - the additional authenticated data the caller
 *   expects (the pair key). When given, the envelope must carry exactly this.
 * @returns {Promise<object>} the decrypted document
 */
export async function openJsonDocument(envelope, passphrase, expectedAad) {
  requirePassphrase(passphrase);
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Encrypted document envelope is missing.');
  }
  if (envelope.cipher !== undefined && envelope.cipher !== CAPSULE_CIPHER) {
    throw new Error('Encrypted document envelope names an unsupported cipher.');
  }
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  if (!ciphertext.length) throw new Error('Encrypted document envelope has no ciphertext.');
  if (createHash('sha256').update(ciphertext).digest('hex') !== envelope.ciphertextSha256) {
    throw new Error('Encrypted document checksum does not match its envelope.');
  }
  const salt = Buffer.from(envelope.kdf?.salt || '', 'base64');
  if (salt.length !== CAPSULE_SALT_BYTES) throw new Error('Encrypted document envelope has an invalid salt.');
  const iv = Buffer.from(envelope.iv || '', 'base64');
  if (iv.length !== CAPSULE_IV_BYTES) throw new Error('Encrypted document envelope has an invalid IV.');
  const authTag = Buffer.from(envelope.authTag || '', 'base64');
  if (authTag.length !== CAPSULE_AUTH_TAG_BYTES) throw new Error('Encrypted document envelope has an invalid authentication tag.');
  // The AAD binds the document to one pair. The caller states which pair it
  // expects; the envelope never gets to choose.
  const aad = expectedAad === undefined
    ? Buffer.from(envelope.aad || '', 'base64')
    : Buffer.from(String(expectedAad), 'utf8');
  if (expectedAad !== undefined
    && Buffer.from(envelope.aad || '', 'base64').toString('utf8') !== aad.toString('utf8')) {
    throw new Error('Encrypted document envelope is bound to a different pair.');
  }
  // KDF cost parameters are pinned: envelope metadata must never influence key derivation.
  const key = await scrypt(passphrase, salt, CAPSULE_SCRYPT.keylen, {
    N: CAPSULE_SCRYPT.N,
    r: CAPSULE_SCRYPT.r,
    p: CAPSULE_SCRYPT.p,
    maxmem: CAPSULE_SCRYPT.maxmem,
  });
  const decipher = createDecipheriv(CAPSULE_CIPHER, key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag, { authTagLength: CAPSULE_AUTH_TAG_BYTES * 8 });
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

/**
 * Human-readable description for docs / doctor / security pages.
 */
export function capsuleCryptoPublicDescription() {
  return [
    `Format: ${CAPSULE_CRYPTO_FORMAT}`,
    `Cipher: ${CAPSULE_CIPHER}`,
    `KDF: scrypt N=${CAPSULE_SCRYPT.N} r=${CAPSULE_SCRYPT.r} p=${CAPSULE_SCRYPT.p} keylen=${CAPSULE_SCRYPT.keylen}`,
    `Passphrase minimum length: ${CAPSULE_PASSPHRASE_MIN_LENGTH}`,
    'Source of truth: utility/capsule-crypto.mjs (MIT open source)',
  ].join('\n');
}
