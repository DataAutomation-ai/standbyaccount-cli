/**
 * A Portabase capsule is one .zip file (owner 2026-11-24: "a capsule is just the backup of a Supabase project ... basically like a zip
 * file"). This module writes and reads that zip with Node alone (no dependency): entries are STORED (the database dump is already
 * zstd-compressed and most Storage files are compressed already), ZIP64 is used wherever a size, an offset or the entry count needs it,
 * and names are UTF-8. Any ordinary unzip tool (Windows Explorer, macOS Archive Utility, `unzip`, 7-Zip) can open the result.
 *
 * Writing is one pass over each source file: the local header is written with placeholders, the data is streamed while its CRC-32 and
 * SHA-256 are computed, then the header's CRC and sizes are filled in at the saved position (the output is a seekable local file).
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, stat } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { crc32 } from 'node:zlib';

const SIG_LOCAL = 0x04034b50, SIG_CENTRAL = 0x02014b50, SIG_EOCD = 0x06054b50, SIG_Z64_EOCD = 0x06064b50, SIG_Z64_LOC = 0x07064b50;
const U32 = 0xffffffff, U16 = 0xffff;
const VERSION = 45; // 4.5: ZIP64
const FLAG_UTF8 = 0x0800;
const CHUNK = 4 * 1024 * 1024;

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** A zip entry name: forward slashes, no leading slash, no "." or ".." segments, no NUL, at most 1024 bytes. */
export function safeEntryName(name) {
  if (typeof name !== 'string' || !name || name.includes('\0') || name.includes('\\') || name.startsWith('/')) fail('capsule_bad_name');
  if (name.split('/').some(part => part === '' || part === '.' || part === '..')) fail('capsule_bad_name');
  if (Buffer.byteLength(name) > 1024) fail('capsule_bad_name');
  return name;
}

function dosTime(date) {
  const d = new Date(date);
  const time = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2);
  const day = ((Math.max(1980, d.getUTCFullYear()) - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
  return { time, day };
}

/**
 * Open a zip for writing at `path`. Returns { addFile(name, filePath), addBuffer(name, buffer), close() }.
 * addFile/addBuffer resolve to { name, size, crc32, sha256 }. close() writes the central directory and resolves to
 * { bytes, entries, sha256 } where sha256 is of the whole zip file (read back once from disk after closing).
 */
export async function createZipWriter(path, { now = new Date() } = {}) {
  const fh = await open(path, 'w', 0o600);
  const stamp = dosTime(now);
  const central = [];
  let offset = 0;
  const write = async (buf, position = null) => {
    const { bytesWritten } = await fh.write(buf, 0, buf.length, position);
    if (bytesWritten !== buf.length) fail('capsule_write_failed');
    if (position === null) offset += buf.length;
  };
  const localHeader = (nameBuf, { crc = 0, size = 0 } = {}) => {
    // Always carry a ZIP64 extra in the local header (sizes are not known until the data is written).
    const extra = Buffer.alloc(20);
    extra.writeUInt16LE(0x0001, 0); extra.writeUInt16LE(16, 2);
    extra.writeBigUInt64LE(BigInt(size), 4); extra.writeBigUInt64LE(BigInt(size), 12);
    const h = Buffer.alloc(30);
    h.writeUInt32LE(SIG_LOCAL, 0); h.writeUInt16LE(VERSION, 4); h.writeUInt16LE(FLAG_UTF8, 6); h.writeUInt16LE(0, 8);
    h.writeUInt16LE(stamp.time, 10); h.writeUInt16LE(stamp.day, 12); h.writeUInt32LE(crc >>> 0, 14);
    h.writeUInt32LE(U32, 18); h.writeUInt32LE(U32, 22); h.writeUInt16LE(nameBuf.length, 26); h.writeUInt16LE(extra.length, 28);
    return Buffer.concat([h, nameBuf, extra]);
  };
  const begin = name => {
    const nameBuf = Buffer.from(safeEntryName(name), 'utf8');
    if (central.some(e => e.name === name)) fail('capsule_duplicate_name');
    return { nameBuf, start: offset };
  };
  const finish = async ({ nameBuf, start }, name, crc, size, sha) => {
    await write(localHeader(nameBuf, { crc, size }), start); // fill in the real CRC and sizes
    const entry = { name, size, crc32: crc >>> 0, sha256: sha, offset: start };
    central.push(entry);
    return { name, size, crc32: entry.crc32, sha256: sha };
  };
  let closed = false;
  const api = {
    async addBuffer(name, buffer) {
      const at = begin(name);
      await write(localHeader(at.nameBuf));
      await write(buffer);
      return finish(at, name, crc32(buffer), buffer.length, createHash('sha256').update(buffer).digest('hex'));
    },
    async addFile(name, filePath) {
      const at = begin(name);
      await write(localHeader(at.nameBuf));
      let crc = 0, size = 0;
      const hash = createHash('sha256');
      for await (const chunk of createReadStream(filePath, { highWaterMark: CHUNK })) {
        crc = crc32(chunk, crc); hash.update(chunk); size += chunk.length;
        await write(chunk);
      }
      return finish(at, name, crc, size, hash.digest('hex'));
    },
    async close() {
      if (closed) fail('capsule_closed');
      closed = true;
      const cdStart = offset;
      for (const e of central) {
        const nameBuf = Buffer.from(e.name, 'utf8');
        const needSize = e.size >= U32, needOffset = e.offset >= U32;
        const z = [];
        if (needSize) { const b = Buffer.alloc(16); b.writeBigUInt64LE(BigInt(e.size), 0); b.writeBigUInt64LE(BigInt(e.size), 8); z.push(b); }
        if (needOffset) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(e.offset), 0); z.push(b); }
        const body = Buffer.concat(z);
        const extra = body.length ? Buffer.concat([Buffer.from([0x01, 0x00, body.length & 0xff, body.length >> 8]), body]) : Buffer.alloc(0);
        const h = Buffer.alloc(46);
        h.writeUInt32LE(SIG_CENTRAL, 0); h.writeUInt16LE((3 << 8) | VERSION, 4); h.writeUInt16LE(VERSION, 6); h.writeUInt16LE(FLAG_UTF8, 8);
        h.writeUInt16LE(0, 10); h.writeUInt16LE(stamp.time, 12); h.writeUInt16LE(stamp.day, 14); h.writeUInt32LE(e.crc32, 16);
        h.writeUInt32LE(needSize ? U32 : e.size, 20); h.writeUInt32LE(needSize ? U32 : e.size, 24);
        h.writeUInt16LE(nameBuf.length, 28); h.writeUInt16LE(extra.length, 30); h.writeUInt16LE(0, 32); h.writeUInt16LE(0, 34); h.writeUInt16LE(0, 36);
        h.writeUInt32LE((0o100644 << 16) >>> 0, 38); h.writeUInt32LE(needOffset ? U32 : e.offset, 42);
        await write(Buffer.concat([h, nameBuf, extra]));
      }
      const cdSize = offset - cdStart;
      const z64 = central.length >= U16 || cdStart >= U32 || cdSize >= U32 || central.some(e => e.size >= U32 || e.offset >= U32);
      if (z64) {
        const rec = Buffer.alloc(56);
        rec.writeUInt32LE(SIG_Z64_EOCD, 0); rec.writeBigUInt64LE(44n, 4); rec.writeUInt16LE((3 << 8) | VERSION, 12); rec.writeUInt16LE(VERSION, 14);
        rec.writeUInt32LE(0, 16); rec.writeUInt32LE(0, 20); rec.writeBigUInt64LE(BigInt(central.length), 24); rec.writeBigUInt64LE(BigInt(central.length), 32);
        rec.writeBigUInt64LE(BigInt(cdSize), 40); rec.writeBigUInt64LE(BigInt(cdStart), 48);
        const recAt = offset;
        await write(rec);
        const loc = Buffer.alloc(20);
        loc.writeUInt32LE(SIG_Z64_LOC, 0); loc.writeUInt32LE(0, 4); loc.writeBigUInt64LE(BigInt(recAt), 8); loc.writeUInt32LE(1, 16);
        await write(loc);
      }
      const end = Buffer.alloc(22);
      end.writeUInt32LE(SIG_EOCD, 0); end.writeUInt16LE(0, 4); end.writeUInt16LE(0, 6);
      end.writeUInt16LE(z64 ? U16 : central.length, 8); end.writeUInt16LE(z64 ? U16 : central.length, 10);
      end.writeUInt32LE(z64 ? U32 : cdSize, 12); end.writeUInt32LE(z64 ? U32 : cdStart, 16); end.writeUInt16LE(0, 20);
      await write(end);
      await fh.sync();
      await fh.close();
      return { bytes: offset, entries: central.length, sha256: await sha256File(path) };
    },
    async abort() { if (!closed) { closed = true; await fh.close().catch(() => {}); } },
  };
  return api;
}

/** SHA-256 of a whole file, streamed. */
export async function sha256File(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path, { highWaterMark: CHUNK })) hash.update(chunk);
  return hash.digest('hex');
}

/** SHA-256 and byte count of a stream of Uint8Array chunks (a downloaded capsule, read back for the check). */
export async function sha256Stream(iterable) {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const chunk of iterable) { hash.update(chunk); bytes += chunk.length; }
  return { sha256: hash.digest('hex'), bytes };
}

/**
 * Read a zip's central directory (local file). Returns [{ name, size, crc32, offset }]. Refuses anything this writer would not make:
 * compressed entries, encrypted entries, names that could escape a folder.
 */
export async function readZipIndex(path) {
  const fh = await open(path, 'r');
  try {
    const { size } = await fh.stat();
    const tailLen = Math.min(size, 22 + 65535 + 20);
    const tail = Buffer.alloc(tailLen);
    await fh.read(tail, 0, tailLen, size - tailLen);
    let at = -1;
    for (let i = tailLen - 22; i >= 0; i--) if (tail.readUInt32LE(i) === SIG_EOCD) { at = i; break; }
    if (at < 0) fail('capsule_not_a_zip');
    let count = tail.readUInt16LE(at + 10), cdSize = tail.readUInt32LE(at + 12), cdStart = tail.readUInt32LE(at + 16);
    if (count === U16 || cdSize === U32 || cdStart === U32) {
      if (at < 20 || tail.readUInt32LE(at - 20) !== SIG_Z64_LOC) fail('capsule_not_a_zip');
      const recAt = Number(tail.readBigUInt64LE(at - 20 + 8));
      const rec = Buffer.alloc(56);
      await fh.read(rec, 0, 56, recAt);
      if (rec.readUInt32LE(0) !== SIG_Z64_EOCD) fail('capsule_not_a_zip');
      count = Number(rec.readBigUInt64LE(32)); cdSize = Number(rec.readBigUInt64LE(40)); cdStart = Number(rec.readBigUInt64LE(48));
    }
    if (cdStart + cdSize > size) fail('capsule_not_a_zip');
    const cd = Buffer.alloc(cdSize);
    await fh.read(cd, 0, cdSize, cdStart);
    const out = [];
    let p = 0;
    for (let n = 0; n < count; n++) {
      if (cd.readUInt32LE(p) !== SIG_CENTRAL) fail('capsule_not_a_zip');
      const flags = cd.readUInt16LE(p + 8), method = cd.readUInt16LE(p + 10);
      if (method !== 0 || (flags & 0x1)) fail('capsule_unsupported_entry');
      const crc = cd.readUInt32LE(p + 16);
      let entrySize = cd.readUInt32LE(p + 24);
      const nameLen = cd.readUInt16LE(p + 28), extraLen = cd.readUInt16LE(p + 30), commentLen = cd.readUInt16LE(p + 32);
      let offset = cd.readUInt32LE(p + 42);
      const name = safeEntryName(cd.subarray(p + 46, p + 46 + nameLen).toString('utf8'));
      let e = p + 46 + nameLen;
      const extraEnd = e + extraLen;
      while (e + 4 <= extraEnd) {
        const id = cd.readUInt16LE(e), len = cd.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let q = e + 4;
          if (cd.readUInt32LE(p + 24) === U32) { entrySize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (cd.readUInt32LE(p + 20) === U32) q += 8;
          if (cd.readUInt32LE(p + 42) === U32) { offset = Number(cd.readBigUInt64LE(q)); q += 8; }
        }
        e += 4 + len;
      }
      out.push({ name, size: entrySize, crc32: crc, offset });
      p = extraEnd + commentLen;
    }
    return out;
  } finally { await fh.close(); }
}

/** One entry's bytes as a stream (stored entries only), by its central-directory record from readZipIndex. */
export async function openZipEntry(path, entry) {
  const fh = await open(path, 'r');
  let start;
  try {
    const h = Buffer.alloc(30);
    await fh.read(h, 0, 30, entry.offset);
    if (h.readUInt32LE(0) !== SIG_LOCAL) fail('capsule_not_a_zip');
    start = entry.offset + 30 + h.readUInt16LE(26) + h.readUInt16LE(28);
  } finally { await fh.close(); }
  if (entry.size === 0) return Readable.from([]);
  return createReadStream(path, { start, end: start + entry.size - 1, highWaterMark: CHUNK });
}

/** Read one small entry fully (the manifest). */
export async function readZipEntryBuffer(path, entry, { max = 64 * 1024 * 1024 } = {}) {
  if (entry.size > max) fail('capsule_entry_too_large');
  const chunks = [];
  for await (const c of await openZipEntry(path, entry)) chunks.push(c);
  return Buffer.concat(chunks);
}

export const fileSize = async p => (await stat(p)).size;
