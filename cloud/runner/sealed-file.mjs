/**
 * The database backup as it rests on the runner's disk: encrypted with a key that exists only in this run's memory
 * (never written, never logged, gone when the copier shuts down), in authenticated blocks with an end marker.
 *
 * Format: "PBSF1\n" + 8-byte random nonce prefix, then blocks: u32 BE ciphertext length | ciphertext | 16-byte tag.
 * Each block is AES-256-GCM with nonce = prefix + u32 block number, and AAD = block number + final flag. Only the
 * last block carries final=1 (it may be empty). So a reader detects, before using any byte of a block:
 *   changed bytes (tag), reordered/dropped blocks (number in nonce+AAD), and a cut-off file (no final block).
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { Readable, Transform } from 'node:stream';

const MAGIC = Buffer.from('PBSF1\n');
const PREFIX_BYTES = 8;
const TAG_BYTES = 16;
export const SEALED_BLOCK_BYTES = 256 * 1024;
const MAX_BLOCK = SEALED_BLOCK_BYTES + 1024;

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** A fresh per-run key (32 bytes). Keep it in memory only. */
export const newFileKey = () => randomBytes(32);

const nonceFor = (prefix, n) => { const nonce = Buffer.alloc(12); prefix.copy(nonce, 0); nonce.writeUInt32BE(n, 8); return nonce; };
const aadFor = (n, final) => { const aad = Buffer.alloc(5); aad.writeUInt32BE(n, 0); aad[4] = final ? 1 : 0; return aad; };

function sealBlock(key, prefix, n, plain, final) {
  const cipher = createCipheriv('aes-256-gcm', key, nonceFor(prefix, n));
  cipher.setAAD(aadFor(n, final));
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  const length = Buffer.alloc(4); length.writeUInt32BE(body.length, 0);
  return Buffer.concat([length, body, cipher.getAuthTag()]);
}

/** Transform: plaintext in, sealed file bytes out. Pipe it into the file write stream. */
export function sealingStream(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) fail('sealed_file_key_invalid');
  const prefix = randomBytes(PREFIX_BYTES);
  let pending = [], pendingBytes = 0, n = 0, started = false;
  const header = stream => { if (!started) { started = true; stream.push(Buffer.concat([MAGIC, prefix])); } };
  return new Transform({
    transform(chunk, _enc, done) {
      header(this);
      pending.push(chunk); pendingBytes += chunk.length;
      if (pendingBytes >= SEALED_BLOCK_BYTES) {
        let all = Buffer.concat(pending);
        while (all.length >= SEALED_BLOCK_BYTES) {
          this.push(sealBlock(key, prefix, n++, all.subarray(0, SEALED_BLOCK_BYTES), false));
          all = all.subarray(SEALED_BLOCK_BYTES);
        }
        pending = [all]; pendingBytes = all.length;
      }
      done();
    },
    flush(done) {
      header(this);
      this.push(sealBlock(key, prefix, n++, Buffer.concat(pending), true));
      done();
    },
  });
}

/**
 * Plaintext of a sealed file, block by block. Each block is checked before it is passed on; a changed, reordered,
 * missing or cut-off block fails with backup_sealed_corrupt / backup_truncated.
 */
export function openSealedFile(path, key) {
  async function* blocks() {
    let buffer = Buffer.alloc(0), prefix = null, n = 0, finished = false;
    for await (const chunk of createReadStream(path)) {
      buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
      if (!prefix) {
        if (buffer.length < MAGIC.length + PREFIX_BYTES) continue;
        if (!buffer.subarray(0, MAGIC.length).equals(MAGIC)) fail('backup_sealed_corrupt');
        prefix = Buffer.from(buffer.subarray(MAGIC.length, MAGIC.length + PREFIX_BYTES));
        buffer = buffer.subarray(MAGIC.length + PREFIX_BYTES);
      }
      while (buffer.length >= 4) {
        if (finished) fail('backup_sealed_corrupt'); // bytes after the final block
        const length = buffer.readUInt32BE(0);
        if (length > MAX_BLOCK) fail('backup_sealed_corrupt');
        if (buffer.length < 4 + length + TAG_BYTES) break;
        const body = buffer.subarray(4, 4 + length), tag = buffer.subarray(4 + length, 4 + length + TAG_BYTES);
        buffer = buffer.subarray(4 + length + TAG_BYTES);
        // Try as a middle block, then as the final one: the tag decides which it really is.
        const open = final => {
          const decipher = createDecipheriv('aes-256-gcm', key, nonceFor(prefix, n));
          decipher.setAAD(aadFor(n, final)); decipher.setAuthTag(tag);
          return Buffer.concat([decipher.update(body), decipher.final()]);
        };
        let plain;
        try { plain = open(false); } catch {
          try { plain = open(true); finished = true; } catch { fail('backup_sealed_corrupt'); }
        }
        n++;
        if (plain.length) yield plain;
      }
    }
    if (!prefix || buffer.length || !finished) fail('backup_truncated');
  }
  return Readable.from(blocks(), { objectMode: false });
}
