/**
 * Storage capsule encryption (`.pbenc`) — MIT, Node built-ins only.
 * Format: docs/CAPSULE-ENCRYPTED-FORMAT.md. Same scheme as utility/capsule-crypto.mjs (scrypt -> AES-256-GCM, constants in
 * capsule-kdf.mjs), applied in segments so a capsule of any size streams through without a whole-file buffer and without
 * running one GCM key/IV past its safe limit.
 *
 *   header (39 bytes, plain, authenticated as AAD of every segment)
 *     "PBCAPENC" | version=1 | kdf=1 (scrypt, pinned) | cipher=1 (AES-256-GCM) | 0 | segment bytes (u32 BE) | salt (16) | nonce prefix (7)
 *   segments: ciphertext (<= segment bytes) + 16-byte GCM tag, each with nonce = prefix | counter (u32 BE) | last-flag (1 byte)
 *
 * Every segment except the last holds exactly `segment bytes` of plaintext; the last (possibly empty) carries last-flag 1.
 * Truncation, reordering, duplication and header edits all fail authentication. Plaintext is released only after its segment
 * passed its tag check. Error `code`s are fixed words; no error ever contains the password or any file content.
 */
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, scrypt as scryptCallback } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { promisify } from 'node:util';
import { CAPSULE_AUTH_TAG_BYTES, CAPSULE_CIPHER, CAPSULE_PASSPHRASE_MIN_LENGTH, CAPSULE_SALT_BYTES, CAPSULE_SCRYPT } from './capsule-kdf.mjs';

const scrypt = promisify(scryptCallback);

export const PBENC_MAGIC = Buffer.from('PBCAPENC', 'latin1');
export const PBENC_VERSION = 1;
export const PBENC_VERSION_V2 = 2;
export const PBENC_NONCE_PREFIX_BYTES = 7;
export const PBENC_HEADER_BYTES = 8 + 4 + 4 + CAPSULE_SALT_BYTES + PBENC_NONCE_PREFIX_BYTES; // 39
export const PBENC_V2_PW_SLOT_BYTES = 12 + 32 + CAPSULE_AUTH_TAG_BYTES; // 60 (iv + wrappedCek + tag)
export const PBENC_V2_MASTER_SLOT_BYTES = CAPSULE_SALT_BYTES + 12 + 32 + CAPSULE_AUTH_TAG_BYTES; // 76 (salt + iv + wrappedCek + tag)
export const PBENC_SEGMENT_BYTES = 4 * 1024 * 1024;
export const PBENC_SEGMENT_MIN = 64 * 1024;
export const PBENC_SEGMENT_MAX = 16 * 1024 * 1024;
export const PBENC_EXTENSION = '.pbenc';
const MAX_SEGMENTS = 0xffffffff;
const RUNNER_MASTER_KEY_RE = /^pbk1_[A-Za-z0-9_-]{43}$/;

const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, capsuleCrypto: true, ...extra }); };

/** Fail closed (fixed code) when the password is missing, not a string or shorter than the product minimum. */
export function requireCapsulePassword(password) {
  if (typeof password !== 'string' || password.length < CAPSULE_PASSPHRASE_MIN_LENGTH) fail('capsule_password_required');
}

const deriveKey = (password, salt) => scrypt(password, salt, CAPSULE_SCRYPT.keylen,
  { N: CAPSULE_SCRYPT.N, r: CAPSULE_SCRYPT.r, p: CAPSULE_SCRYPT.p, maxmem: CAPSULE_SCRYPT.maxmem });

function deriveMasterSlotKey(masterKey, salt) {
  if (typeof masterKey !== 'string' || !RUNNER_MASTER_KEY_RE.test(masterKey.trim())) fail('invalid_master_key');
  return Buffer.from(hkdfSync('sha256', Buffer.from(masterKey.trim(), 'utf8'), salt, Buffer.from('pbenc-v2-master-key', 'utf8'), 32));
}

function wrapCek(cek, kek, prefixHeader, slotLabel) {
  const iv = randomBytes(12);
  const cipher = createCipheriv(CAPSULE_CIPHER, kek, iv, { authTagLength: CAPSULE_AUTH_TAG_BYTES });
  cipher.setAAD(Buffer.concat([prefixHeader, Buffer.from(slotLabel, 'utf8')]));
  const wrapped = Buffer.concat([cipher.update(cek), cipher.final()]);
  return Buffer.concat([iv, wrapped, cipher.getAuthTag()]);
}

function unwrapCek(slotBuf, kek, prefixHeader, slotLabel) {
  const iv = slotBuf.subarray(0, 12);
  const wrapped = slotBuf.subarray(12, 44);
  const tag = slotBuf.subarray(44, 60);
  const decipher = createDecipheriv(CAPSULE_CIPHER, kek, iv, { authTagLength: CAPSULE_AUTH_TAG_BYTES });
  decipher.setAAD(Buffer.concat([prefixHeader, Buffer.from(slotLabel, 'utf8')]));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(wrapped), decipher.final()]);
}

function nonce(prefix, counter, last) {
  const n = Buffer.alloc(12);
  prefix.copy(n, 0);
  n.writeUInt32BE(counter, PBENC_NONCE_PREFIX_BYTES);
  n[11] = last ? 1 : 0;
  return n;
}

/** Collects chunks and hands out exact-size pieces without re-copying the whole backlog for every chunk. */
class Queue {
  constructor() { this.chunks = []; this.length = 0; }
  push(chunk) { this.chunks.push(chunk); this.length += chunk.length; }
  take(n) {
    const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.length);
    const out = all.subarray(0, n);
    const rest = all.subarray(n);
    this.chunks = rest.length ? [rest] : [];
    this.length = rest.length;
    return out;
  }
}

/**
 * Encrypt a byte source (an async iterable of Buffers) into the .pbenc byte stream. Yields the header, then each sealed segment.
 * When `masterKey` (the customer's initial runner master key `pbk1_...`) is supplied, writes a `.pbenc` v2 dual-slot envelope so
 * BOTH `password` AND `masterKey` can independently decrypt every segment of the capsule and all its objects.
 * Without `masterKey`, writes the classic `.pbenc` v1 format (100% backward compatible).
 * @param {AsyncIterable<Buffer>} source plaintext
 * @param {string} password the customer's capsule password (>= 16 characters)
 */
export async function* encryptSegments(source, password, { segmentBytes = PBENC_SEGMENT_BYTES, masterKey = null } = {}) {
  requireCapsulePassword(password);
  if (!Number.isInteger(segmentBytes) || segmentBytes < PBENC_SEGMENT_MIN || segmentBytes > PBENC_SEGMENT_MAX) fail('capsule_header_invalid');
  const hasMasterKey = typeof masterKey === 'string' && RUNNER_MASTER_KEY_RE.test(masterKey.trim());
  const salt = randomBytes(CAPSULE_SALT_BYTES);
  const prefix = randomBytes(PBENC_NONCE_PREFIX_BYTES);
  const prefixHeader = Buffer.alloc(PBENC_HEADER_BYTES);
  PBENC_MAGIC.copy(prefixHeader, 0);
  prefixHeader[8] = hasMasterKey ? PBENC_VERSION_V2 : PBENC_VERSION;
  prefixHeader[9] = 1;
  prefixHeader[10] = 1;
  prefixHeader[11] = hasMasterKey ? 2 : 0;
  prefixHeader.writeUInt32BE(segmentBytes, 12);
  salt.copy(prefixHeader, 16);
  prefix.copy(prefixHeader, 16 + CAPSULE_SALT_BYTES);

  let header = prefixHeader;
  let key;
  if (hasMasterKey) {
    const cek = randomBytes(32);
    const pwKek = await deriveKey(password, salt);
    const masterSalt = randomBytes(CAPSULE_SALT_BYTES);
    const masterKek = deriveMasterSlotKey(masterKey, masterSalt);
    try {
      const pwSlot = wrapCek(cek, pwKek, prefixHeader, 'slot:password');
      const masterSlot = Buffer.concat([masterSalt, wrapCek(cek, masterKek, prefixHeader, 'slot:master')]);
      header = Buffer.concat([prefixHeader, pwSlot, masterSlot]);
      key = cek;
    } finally {
      pwKek.fill(0);
      masterKek.fill(0);
    }
  } else {
    key = await deriveKey(password, salt);
  }
  const seal = (plain, counter, last) => {
    const cipher = createCipheriv(CAPSULE_CIPHER, key, nonce(prefix, counter, last), { authTagLength: CAPSULE_AUTH_TAG_BYTES });
    cipher.setAAD(header);
    const body = Buffer.concat([cipher.update(plain), cipher.final()]);
    return Buffer.concat([body, cipher.getAuthTag()]);
  };
  try {
    yield Buffer.from(header);
    const queue = new Queue();
    let counter = 0;
    for await (const chunk of source) {
      queue.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      // A segment is sealed as non-final only while more bytes are waiting behind it, so the last one is always known.
      while (queue.length > segmentBytes) {
        if (counter >= MAX_SEGMENTS) fail('capsule_too_large');
        yield seal(queue.take(segmentBytes), counter++, false);
      }
    }
    yield seal(queue.length ? queue.take(queue.length) : Buffer.alloc(0), counter, true);
  } finally { key.fill(0); }
}

/**
 * Decrypt a .pbenc byte source (v1 or v2) into plaintext using either the capsule password OR the customer's
 * initial runner master key (`pbk1_...` for v2 dual-slot capsules), yielding each segment only after its tag verified.
 * Fixed error codes: capsule_not_encrypted, capsule_format_unsupported, capsule_header_invalid, capsule_decrypt_failed
 * (first segment / key unwrap: wrong password/key or damaged), capsule_damaged (a later segment), capsule_truncated.
 */
export async function* decryptSegments(source, password) {
  requireCapsulePassword(password);
  const queue = new Queue();
  const iterator = source[Symbol.asyncIterator]();
  let ended = false;
  const fill = async need => {
    while (!ended && queue.length < need) {
      const { value, done } = await iterator.next();
      if (done) ended = true; else queue.push(Buffer.isBuffer(value) ? value : Buffer.from(value));
    }
  };
  try {
    await fill(PBENC_HEADER_BYTES);
    const peek = Buffer.concat(queue.chunks, queue.length);
    if (peek.length < PBENC_MAGIC.length || !peek.subarray(0, PBENC_MAGIC.length).equals(PBENC_MAGIC)) fail('capsule_not_encrypted');
    if (peek.length < PBENC_HEADER_BYTES) fail('capsule_truncated');
    const version = peek[8];
    if (version !== PBENC_VERSION && version !== PBENC_VERSION_V2) fail('capsule_format_unsupported');
    if (peek[9] !== 1 || peek[10] !== 1) fail('capsule_format_unsupported');
    if (version === PBENC_VERSION && peek[11] !== 0) fail('capsule_format_unsupported');
    const slotCount = version === PBENC_VERSION_V2 ? peek[11] : 0;
    if (version === PBENC_VERSION_V2 && slotCount !== 1 && slotCount !== 2) fail('capsule_format_unsupported');
    const segmentBytes = peek.readUInt32BE(12);
    if (segmentBytes < PBENC_SEGMENT_MIN || segmentBytes > PBENC_SEGMENT_MAX) fail('capsule_header_invalid');

    const totalHeaderBytes = version === PBENC_VERSION_V2
      ? PBENC_HEADER_BYTES + PBENC_V2_PW_SLOT_BYTES + (slotCount === 2 ? PBENC_V2_MASTER_SLOT_BYTES : 0)
      : PBENC_HEADER_BYTES;
    await fill(totalHeaderBytes);
    if (queue.length < totalHeaderBytes) fail('capsule_truncated');

    const header = Buffer.from(queue.take(totalHeaderBytes));
    const prefixHeader = header.subarray(0, PBENC_HEADER_BYTES);
    const salt = prefixHeader.subarray(16, 16 + CAPSULE_SALT_BYTES);
    const prefix = prefixHeader.subarray(16 + CAPSULE_SALT_BYTES, PBENC_HEADER_BYTES);

    let key;
    if (version === PBENC_VERSION_V2) {
      const pwSlot = header.subarray(PBENC_HEADER_BYTES, PBENC_HEADER_BYTES + PBENC_V2_PW_SLOT_BYTES);
      let unwrapped = null;
      if (slotCount === 2 && RUNNER_MASTER_KEY_RE.test(password.trim())) {
        const masterOffset = PBENC_HEADER_BYTES + PBENC_V2_PW_SLOT_BYTES;
        const masterSalt = header.subarray(masterOffset, masterOffset + CAPSULE_SALT_BYTES);
        const masterSlot = header.subarray(masterOffset + CAPSULE_SALT_BYTES, masterOffset + PBENC_V2_MASTER_SLOT_BYTES);
        const masterKek = deriveMasterSlotKey(password, masterSalt);
        try { unwrapped = unwrapCek(masterSlot, masterKek, prefixHeader, 'slot:master'); }
        catch { unwrapped = null; }
        finally { masterKek.fill(0); }
      }
      if (!unwrapped) {
        const pwKek = await deriveKey(password, salt);
        try { unwrapped = unwrapCek(pwSlot, pwKek, prefixHeader, 'slot:password'); }
        catch { fail('capsule_decrypt_failed'); }
        finally { pwKek.fill(0); }
      }
      key = unwrapped;
    } else {
      key = await deriveKey(password, salt);
    }

    const unseal = (sealed, counter, last) => {
      if (sealed.length < CAPSULE_AUTH_TAG_BYTES) fail('capsule_truncated');
      const decipher = createDecipheriv(CAPSULE_CIPHER, key, nonce(prefix, counter, last), { authTagLength: CAPSULE_AUTH_TAG_BYTES });
      decipher.setAAD(header);
      decipher.setAuthTag(sealed.subarray(sealed.length - CAPSULE_AUTH_TAG_BYTES));
      try { return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - CAPSULE_AUTH_TAG_BYTES)), decipher.final()]); }
      catch { return fail(counter === 0 ? 'capsule_decrypt_failed' : 'capsule_damaged'); }
    };
    try {
      const full = segmentBytes + CAPSULE_AUTH_TAG_BYTES;
      let counter = 0;
      for (;;) {
        await fill(full + 1);
        if (queue.length > full) {
          if (counter >= MAX_SEGMENTS) fail('capsule_damaged');
          yield unseal(queue.take(full), counter++, false);
          continue;
        }
        if (!queue.length) fail('capsule_truncated'); // no segment at all, or the last-flagged one is missing
        yield unseal(queue.take(queue.length), counter, true);
        return;
      }
    } finally { key.fill(0); }
  } finally { if (!ended) await iterator.return?.(); }
}

/** SHA-256 and byte count of an async iterable, passed through unchanged. */
export async function* tapBytes(source, into) {
  const hash = createHash('sha256');
  into.bytes = 0;
  into.sha256 = null;
  for await (const chunk of source) { hash.update(chunk); into.bytes += chunk.length; yield chunk; }
  into.sha256 = hash.digest('hex');
}

/**
 * Encrypt a file to a new file (must not exist). Returns the plaintext and ciphertext sizes and SHA-256 (hex).
 * Streams; never holds more than a few segments in memory.
 */
export async function encryptFileToPbenc(inputPath, outputPath, password, { masterKey = null } = {}) {
  requireCapsulePassword(password);
  const plain = {}, cipher = {};
  await pipeline(Readable.from(tapBytes(encryptSegments(tapBytes(createReadStream(inputPath), plain), password, { masterKey }), cipher)),
    createWriteStream(outputPath, { flags: 'wx', mode: 0o600 }));
  return { plainBytes: plain.bytes, plainSha256: plain.sha256, bytes: cipher.bytes, sha256: cipher.sha256, masterKeyWrapped: Boolean(masterKey && RUNNER_MASTER_KEY_RE.test(masterKey.trim())) };
}

/**
 * Cryptographically proves that a `.pbenc` file on disk can be decrypted end-to-end with the
 * customer's initial runner master key (`pbk1_...`), returning `{ bytes, sha256 }` of the decrypted plaintext.
 */
export async function verifyPbencWithMasterKey(pbencPath, masterKey) {
  const plain = {};
  for await (const _ of tapBytes(decryptSegments(createReadStream(pbencPath), masterKey), plain)) { /* verified stream */ }
  return { plainBytes: plain.bytes, plainSha256: plain.sha256 };
}

/** Decrypt a .pbenc file to a new file (must not exist). Returns the plaintext size and SHA-256. On failure the partial output is removed. */
export async function decryptPbencFile(inputPath, outputPath, password) {
  requireCapsulePassword(password);
  const plain = {};
  const { access, rm } = await import('node:fs/promises');
  if (await access(outputPath).then(() => true, () => false)) throw new Error('Output file already exists; choose a new name. Nothing was overwritten or deleted.');
  try {
    await pipeline(Readable.from(tapBytes(decryptSegments(createReadStream(inputPath), password), plain)), createWriteStream(outputPath, { flags: 'wx', mode: 0o600 }));
  } catch (error) {
    if (error?.code !== 'EEXIST') await rm(outputPath, { force: true }).catch(() => {});
    throw error;
  }
  return { plainBytes: plain.bytes, plainSha256: plain.sha256 };
}
