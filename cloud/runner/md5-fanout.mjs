/**
 * Content-agnostic MD5 fan-out transfer.
 *
 * One archive file is split into fixed-size byte chunks. Each chunk's md5
 * picks a copier by its first hex character, so copiers own disjoint chunk
 * sets without knowing anything about what the bytes contain. The receiving
 * side checks every chunk's md5, asks only for mismatched chunks again,
 * reassembles them in index order and checks the whole-file sha256 and md5.
 *
 * No connections, no environment and no logging here. Transports are
 * injected; `createDirectoryTransport` is the runner-local one.
 */
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, open, readdir, readFile, rename, rm, stat } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { pipeline } from 'node:stream/promises';

export const HEX = Object.freeze('0123456789abcdef'.split(''));
export const COPIER_COUNTS = Object.freeze([4, 8, 16]);
export const DEFAULT_COPIERS = 8;
export const DEFAULT_CHUNK_BYTES = 64 * 1024 * 1024;
export const MIN_CHUNK_BYTES = 64 * 1024;
export const MAX_CHUNK_BYTES = 1024 * 1024 * 1024;
export const DEFAULT_MAX_ATTEMPTS = 3;

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Accept 4, 8 or 16 (number or decimal string). Anything else is refused. */
export function parseCopierCount(value = DEFAULT_COPIERS) {
  const n = typeof value === 'string' && /^\d{1,2}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (!COPIER_COUNTS.includes(n)) fail('invalid_copier_count');
  return n;
}

export function parseChunkBytes(value = DEFAULT_CHUNK_BYTES) {
  const n = typeof value === 'string' && /^\d{1,12}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (!Number.isSafeInteger(n) || n < MIN_CHUNK_BYTES || n > MAX_CHUNK_BYTES) fail('invalid_chunk_bytes');
  return n;
}

/** [['0','1'], ['2','3'], ...] for 8 copiers; 4 → 4 chars each; 16 → 1 each. */
export function hexAssignment(copiers = DEFAULT_COPIERS) {
  const n = parseCopierCount(copiers);
  const width = HEX.length / n;
  return Array.from({ length: n }, (_, i) => HEX.slice(i * width, (i + 1) * width));
}

export function md5Hex(value) {
  return createHash('md5').update(value).digest('hex');
}

/** Index of the copier that owns a hex digest under `assignment`. */
export function copierForDigest(digest, assignment) {
  const first = typeof digest === 'string' ? digest[0] : undefined;
  const index = assignment.findIndex(chars => chars.includes(first));
  if (index < 0) fail('invalid_digest');
  return index;
}

/** Copier for an arbitrary key (e.g. a Storage path): md5(key) first hex char. */
export function copierForKey(key, assignment) {
  return copierForDigest(md5Hex(String(key)), assignment);
}

/** Group items by owning copier. `digestOf(item)` must return a hex md5. */
export function fanOut(items, copiers, digestOf) {
  const assignment = hexAssignment(copiers);
  const lanes = assignment.map(() => []);
  for (const item of items) lanes[copierForDigest(digestOf(item), assignment)].push(item);
  return lanes;
}

/** Runner staging must be an absolute path and never the F: drive. */
export function assertStagePath(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || /^[fF]:/.test(path) || /^\/(?:mnt\/)?f(?:\/|$)/i.test(path.replace(/\\/g, '/'))) {
    fail('invalid_stage_path');
  }
  return path;
}

/**
 * Hash one file in a single pass: whole-file sha256 + md5 and each fixed-size
 * chunk's md5. Chunks are byte ranges of the file; nothing is written.
 */
export async function planChunks(path, chunkBytes = DEFAULT_CHUNK_BYTES) {
  const size = parseChunkBytes(chunkBytes);
  const sha256 = createHash('sha256'), md5 = createHash('md5');
  const chunks = [];
  let chunk = createHash('md5'), chunkSize = 0, offset = 0;
  const close = () => {
    chunks.push({ index: chunks.length, offset: offset - chunkSize, size: chunkSize, md5: chunk.digest('hex') });
    chunk = createHash('md5'); chunkSize = 0;
  };
  for await (const block of createReadStream(path, { highWaterMark: 1024 * 1024 })) {
    sha256.update(block); md5.update(block);
    let at = 0;
    while (at < block.length) {
      const take = Math.min(size - chunkSize, block.length - at);
      chunk.update(block.subarray(at, at + take));
      chunkSize += take; offset += take; at += take;
      if (chunkSize === size) close();
    }
  }
  if (chunkSize > 0 || chunks.length === 0) close();
  return { schemaVersion: 1, chunkBytes: size, size: offset, sha256: sha256.digest('hex'), md5: md5.digest('hex'), chunks };
}

export async function readChunk(path, chunk) {
  const handle = await open(path, 'r');
  try {
    const buffer = Buffer.alloc(chunk.size);
    const { bytesRead } = await handle.read(buffer, 0, chunk.size, chunk.offset);
    if (bytesRead !== chunk.size) fail('chunk_read_short');
    return buffer;
  } finally { await handle.close(); }
}

/**
 * Directory transport on runner-local ephemeral disk. A remote transport
 * (object store prefix, second runner) implements the same four methods:
 * put(index, bytes), get(index), digest(index) → md5 | null, clear().
 */
export function createDirectoryTransport(directory) {
  assertStagePath(directory);
  const file = index => join(directory, `chunk-${String(index).padStart(6, '0')}`);
  return {
    kind: 'directory',
    async put(index, bytes) {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      const tmp = `${file(index)}.part`;
      const handle = await open(tmp, 'w', 0o600);
      try { await handle.writeFile(bytes); } finally { await handle.close(); }
      await rename(tmp, file(index));
    },
    async get(index) { return readFile(file(index)); },
    async digest(index) {
      try {
        await stat(file(index));
        const hash = createHash('md5');
        for await (const block of createReadStream(file(index))) hash.update(block);
        return hash.digest('hex');
      } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    },
    async remove(index) { await rm(file(index), { force: true }); },
    async clear() {
      let names = [];
      try { names = await readdir(directory); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      await Promise.all(names.filter(name => name.startsWith('chunk-')).map(name => rm(join(directory, name), { force: true })));
    },
  };
}

/**
 * Send `indexes` (default: all) with every copier working its own lane in
 * parallel. Within a lane chunks go one at a time: they are large already.
 * Returns per-copier sent counts.
 */
export async function sendChunks({ archivePath, plan, transport, copiers = DEFAULT_COPIERS, indexes = null }) {
  const wanted = indexes ? new Set(indexes) : null;
  const chunks = plan.chunks.filter(chunk => !wanted || wanted.has(chunk.index));
  const lanes = fanOut(chunks, copiers, chunk => chunk.md5);
  const sent = await Promise.all(lanes.map(async lane => {
    for (const chunk of lane) await transport.put(chunk.index, await readChunk(archivePath, chunk));
    return lane.length;
  }));
  return { sent };
}

/** Receiver-side check: indexes whose received md5 is missing or wrong. */
export async function mismatchedChunks({ plan, transport }) {
  const digests = await Promise.all(plan.chunks.map(chunk => transport.digest(chunk.index)));
  return plan.chunks.filter((chunk, i) => digests[i] !== chunk.md5).map(chunk => chunk.index);
}

/**
 * Full send, then verify; re-send only mismatched chunks until clean or out
 * of attempts. `afterSend` is a test hook run between send and verify.
 */
export async function transferChunks({ archivePath, plan, transport, copiers = DEFAULT_COPIERS,
  maxAttempts = DEFAULT_MAX_ATTEMPTS, afterSend = null }) {
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 10) fail('invalid_max_attempts');
  let indexes = null;
  const rounds = [];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const { sent } = await sendChunks({ archivePath, plan, transport, copiers, indexes });
    if (afterSend) await afterSend({ attempt, indexes });
    const mismatched = await mismatchedChunks({ plan, transport });
    rounds.push({ attempt, sent: sent.reduce((a, b) => a + b, 0), perCopier: sent, mismatched: mismatched.length });
    if (!mismatched.length) return { ok: true, rounds, mismatched: [] };
    indexes = mismatched;
  }
  return { ok: false, rounds, mismatched: indexes };
}

/** Write chunks in index order into one file and check whole-file hashes. */
export async function reassemble({ plan, transport, outPath }) {
  const sha256 = createHash('sha256'), md5 = createHash('md5');
  let size = 0;
  async function* ordered() {
    for (const chunk of [...plan.chunks].sort((a, b) => a.index - b.index)) {
      const bytes = await transport.get(chunk.index);
      if (md5Hex(bytes) !== chunk.md5 || bytes.length !== chunk.size) fail('chunk_changed_before_reassembly');
      sha256.update(bytes); md5.update(bytes); size += bytes.length;
      yield bytes;
    }
  }
  await pipeline(ordered, createWriteStream(outPath, { flags: 'wx', mode: 0o600 }));
  const result = { size, sha256: sha256.digest('hex'), md5: md5.digest('hex') };
  return { ...result, ok: result.size === plan.size && result.sha256 === plan.sha256 && result.md5 === plan.md5 };
}

/**
 * The only copy outcome that leaves the runner: match or fail for the run.
 * No table names, bucket ids, object names, counts or hashes, whatever
 * `summary` carries.
 */
export function publicCopyResult(summary) {
  const verification = summary && summary.verified === true && summary.mismatched === 0 ? 'match' : 'fail';
  return { schemaVersion: 1, verification };
}
