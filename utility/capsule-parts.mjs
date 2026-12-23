/**
 * Split capsules. The encrypted payload (capsule.pbase) can be stored as numbered parts instead of one file:
 *
 *   capsule.pbase.part-0001, capsule.pbase.part-0002, ...
 *
 * The encryption is untouched: joining the parts in order gives back exactly the original ciphertext, so the same
 * ciphertext SHA-256 and the same key apply. Readers use a joined *stream* (createCipherReadStream), never a joined file
 * and never a whole-file buffer, so opening a split capsule needs no extra disk and no 2 GiB read.
 *
 * Each part carries its own SHA-256 in capsule.json (`parts.items`), so a bad or missing part is named on its own.
 * See docs/CAPSULE-PARTS-PLAN.md.
 */
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync } from 'node:fs';
import { open, readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

export const CIPHER_FILE = 'capsule.pbase';
export const PART_PREFIX = `${CIPHER_FILE}.part-`;
export const PARTS_FORMAT_VERSION = 1;
export const DEFAULT_PART_BYTES = 256 * 1024 * 1024;
/** Capsules at or below this ciphertext size stay a single file unless a part size is asked for explicitly. */
export const DEFAULT_SPLIT_THRESHOLD_BYTES = 1024 * 1024 * 1024;
export const MIN_PART_BYTES = 1024 * 1024;
const PART_RE = /^capsule\.pbase\.part-(\d{4,})$/;

export const partName = index => `${PART_PREFIX}${String(index).padStart(4, '0')}`;
export const isPartName = name => PART_RE.test(String(name));

/** "256M", "1G", "134217728" -> bytes. 0 / "off" -> 0 (no splitting). Throws on anything else. */
export function parsePartSize(value) {
  if (value === undefined || value === null || value === '') return null;
  const text = String(value).trim().toLowerCase();
  if (text === '0' || text === 'off' || text === 'none') return 0;
  const m = /^(\d+)\s*(k|m|g)?b?$/.exec(text);
  if (!m) throw new Error(`Invalid part size "${value}". Use bytes or a size such as 256M or 1G; 0 turns splitting off.`);
  const bytes = Number(m[1]) * ({ k: 1024, m: 1024 ** 2, g: 1024 ** 3 }[m[2]] || 1);
  if (!Number.isSafeInteger(bytes) || bytes < MIN_PART_BYTES) throw new Error(`A part must be at least ${MIN_PART_BYTES} bytes.`);
  return bytes;
}

/**
 * Decide the part size for a ciphertext of `totalBytes`: an explicit size always splits (when the file is larger than one
 * part); with none given, only capsules above the default threshold are split. Returns 0 for "keep one file".
 */
export function choosePartBytes(totalBytes, requested = null) {
  if (requested === 0) return 0;
  if (requested) return totalBytes > requested ? requested : 0;
  return totalBytes > DEFAULT_SPLIT_THRESHOLD_BYTES ? DEFAULT_PART_BYTES : 0;
}

/** Part files in a capsule folder, in order, with sizes. [] for a single-file capsule. */
export async function listCipherParts(capsuleDir) {
  const names = (await readdir(capsuleDir)).filter(isPartName)
    .sort((a, b) => Number(PART_RE.exec(a)[1]) - Number(PART_RE.exec(b)[1]));
  const out = [];
  for (const name of names) out.push({ name, path: join(capsuleDir, name), bytes: (await stat(join(capsuleDir, name))).size });
  return out;
}

/** True when the folder holds the ciphertext, whole or in parts. */
export async function hasCipher(capsuleDir) {
  if (existsSync(join(capsuleDir, CIPHER_FILE))) return true;
  return (await listCipherParts(capsuleDir)).length > 0;
}

/** Fail closed on a folder that has both forms, or neither. */
async function cipherSources(capsuleDir, expected = null) {
  const whole = join(capsuleDir, CIPHER_FILE);
  const parts = await listCipherParts(capsuleDir);
  if (existsSync(whole) && parts.length) throw new Error('Capsule has both capsule.pbase and part files; refusing to guess.');
  if (existsSync(whole)) return [{ name: CIPHER_FILE, path: whole }];
  if (!parts.length) throw new Error(`Encrypted capsule not found: ${whole}`);
  if (expected) assertPartsListed(parts, expected);
  else assertContiguous(parts);
  return parts;
}

function assertContiguous(parts) {
  parts.forEach((part, i) => {
    if (partName(i + 1) !== part.name) throw new Error(`Capsule part missing or out of order: expected ${partName(i + 1)}, found ${part.name}.`);
  });
}

function assertPartsListed(parts, expected) {
  assertContiguous(parts);
  if (parts.length !== expected.count) throw new Error(`Capsule has ${parts.length} part(s); capsule.json lists ${expected.count}.`);
  parts.forEach((part, i) => {
    if (part.name !== expected.items[i].name) throw new Error(`Capsule part ${part.name} is not the one capsule.json lists (${expected.items[i].name}).`);
    if (part.bytes !== expected.items[i].bytes) throw new Error(`Capsule part ${part.name} is ${part.bytes} bytes; capsule.json lists ${expected.items[i].bytes}.`);
  });
}

/** The whole ciphertext as one stream, in order, without ever holding more than one chunk. `expected` = capsule.json `parts`. */
export function createCipherReadStream(capsuleDir, expected = null) {
  const out = new PassThrough();
  (async () => {
    const sources = await cipherSources(capsuleDir, expected);
    for (const source of sources) {
      await new Promise((resolve, reject) => {
        const stream = createReadStream(source.path);
        stream.on('error', reject);
        stream.on('end', resolve);
        stream.pipe(out, { end: false });
      });
    }
    out.end();
  })().catch(error => out.destroy(error));
  return out;
}

/** SHA-256 of the whole ciphertext (equals `encryption.ciphertextSha256` for a good capsule). */
export async function hashCipher(capsuleDir, expected = null) {
  const hash = createHash('sha256');
  for await (const chunk of createCipherReadStream(capsuleDir, expected)) hash.update(chunk);
  return hash.digest('hex');
}

async function hashPath(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

/**
 * Cut capsule.pbase into parts of `partBytes`, hash each, remove capsule.pbase, and return the `parts` block for
 * capsule.json. Nothing is removed unless every part is written and the sizes add up to the original.
 */
export async function splitCipher(capsuleDir, partBytes) {
  if (!Number.isSafeInteger(partBytes) || partBytes < MIN_PART_BYTES) throw new Error(`A part must be at least ${MIN_PART_BYTES} bytes.`);
  const whole = join(capsuleDir, CIPHER_FILE);
  if (!existsSync(whole)) throw new Error(`Encrypted capsule not found: ${whole}`);
  if ((await listCipherParts(capsuleDir)).length) throw new Error('Capsule is already split.');
  const total = (await stat(whole)).size;
  const wholeHash = createHash('sha256');
  const items = [];
  const input = await open(whole, 'r');
  try {
    let index = 0;
    for (let offset = 0; offset < total; offset += partBytes) {
      index += 1;
      const length = Math.min(partBytes, total - offset);
      const name = partName(index);
      const partHash = createHash('sha256');
      const source = Readable.from((async function* () {
        const buffer = Buffer.allocUnsafe(Math.min(length, 8 * 1024 * 1024));
        let done = 0;
        while (done < length) {
          const { bytesRead } = await input.read(buffer, 0, Math.min(buffer.length, length - done), offset + done);
          if (bytesRead === 0) throw new Error('Encrypted capsule ended early while splitting.');
          const chunk = Buffer.from(buffer.subarray(0, bytesRead));
          partHash.update(chunk); wholeHash.update(chunk); done += bytesRead;
          yield chunk;
        }
      })());
      await pipeline(source, createWriteStream(join(capsuleDir, name), { flags: 'wx' }));
      items.push({ name, bytes: length, sha256: partHash.digest('hex') });
    }
  } catch (error) {
    for (const item of items) await rm(join(capsuleDir, item.name), { force: true });
    throw error;
  } finally { await input.close(); }
  const sum = items.reduce((n, item) => n + item.bytes, 0);
  if (sum !== total) throw new Error('Split parts do not add up to the encrypted capsule.');
  await rm(whole);
  return { formatVersion: PARTS_FORMAT_VERSION, partBytes, count: items.length, totalBytes: total, sha256: wholeHash.digest('hex'), items };
}

/** Check a split capsule against capsule.json `parts`: every part present, right size, right hash, none extra. */
export async function verifyCipherParts(capsuleDir, expected) {
  if (!expected || expected.formatVersion !== PARTS_FORMAT_VERSION || !Array.isArray(expected.items) || expected.items.length !== expected.count) {
    throw new Error('capsule.json has no valid parts list.');
  }
  const parts = await listCipherParts(capsuleDir);
  if (existsSync(join(capsuleDir, CIPHER_FILE))) throw new Error('Capsule has both capsule.pbase and part files; refusing to guess.');
  assertPartsListed(parts, expected);
  for (const [i, part] of parts.entries()) {
    if (await hashPath(part.path) !== expected.items[i].sha256) throw new Error(`Capsule part ${part.name} is damaged (checksum differs). Re-fetch only this part.`);
  }
  if (await hashCipher(capsuleDir, expected) !== expected.sha256) throw new Error('Capsule parts joined do not match the recorded checksum.');
  return { parts: parts.length, bytes: expected.totalBytes };
}

/** Write the joined ciphertext to one file (only for tools that need a single file). */
export async function joinCipher(capsuleDir, outputPath, expected = null) {
  await pipeline(createCipherReadStream(capsuleDir, expected), createWriteStream(outputPath, { flags: 'wx' }));
}

/**
 * For the tools that still need one capsule.pbase file (private review, prepared replay, vault reads): refuse a split
 * capsule by name instead of failing as "missing" or reading it wrongly. `metadata` is the capsule.json object, if known.
 */
export async function refuseSplitCapsule(capsuleDir, metadata = null) {
  const split = Boolean(metadata?.parts) || (!existsSync(join(capsuleDir, CIPHER_FILE)) && (await listCipherParts(capsuleDir)).length > 0);
  if (split) throw Object.assign(new Error('capsule_split_unsupported'), { code: 'capsule_split_unsupported' });
}
