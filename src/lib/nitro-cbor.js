/**
 * Minimal CBOR (RFC 8949) codec for AWS Nitro attestation documents.
 * Pure JS (browser + Node): supports the subset attestation uses --
 * unsigned/negative ints, byte/text strings, arrays, maps (as JS Map so
 * integer PCR keys survive), booleans and null, and indefinite-length
 * arrays/maps (the real document payload is one). Indefinite strings and
 * floats are rejected, never guessed. Depth/breadth caps keep a hostile
 * document from exhausting the verifier.
 */

const fail = code => Object.assign(new Error(code), { code });

const MAX_DEPTH = 16;
const MAX_ITEMS = 4096;

function readArgument(bytes, offset, info) {
  if (info < 24) return [info, offset];
  const widths = { 24: 1, 25: 2, 26: 4, 27: 8 };
  const width = widths[info];
  if (!width || offset + width > bytes.length) throw fail('bad_cbor');
  let value = 0n;
  for (let i = 0; i < width; i += 1) value = (value << 8n) | BigInt(bytes[offset + i]);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw fail('bad_cbor');
  return [Number(value), offset + width];
}

function decodeItem(bytes, offset, depth) {
  if (depth > MAX_DEPTH || offset >= bytes.length) throw fail('bad_cbor');
  const initial = bytes[offset];
  const major = initial >> 5;
  const info = initial & 0x1f;
  offset += 1;
  if (major === 7) {
    if (info === 20) return [false, offset];
    if (info === 21) return [true, offset];
    if (info === 22) return [null, offset];
    throw fail('bad_cbor');
  }
  // Indefinite-length arrays and maps (ended by the 0xff break byte): the
  // Nitro Secure Module writes the document payload as one. Item counts are
  // still capped. Indefinite strings never appear and stay refused.
  if (info === 31) {
    if (major !== 4 && major !== 5) throw fail('bad_cbor');
    const out = major === 4 ? [] : new Map();
    for (let count = 0; ; count += 1) {
      if (offset >= bytes.length || count > MAX_ITEMS) throw fail('bad_cbor');
      if (bytes[offset] === 0xff) return [out, offset + 1];
      const [first, afterFirst] = decodeItem(bytes, offset, depth + 1);
      if (major === 4) { out.push(first); offset = afterFirst; continue; }
      const [value, next] = decodeItem(bytes, afterFirst, depth + 1);
      out.set(first, value); offset = next;
    }
  }
  const [argument, after] = readArgument(bytes, offset, info);
  offset = after;
  switch (major) {
    case 0: return [argument, offset];
    case 1: return [-1 - argument, offset];
    case 2: case 3: {
      if (offset + argument > bytes.length) throw fail('bad_cbor');
      const slice = bytes.subarray(offset, offset + argument);
      return [major === 2 ? new Uint8Array(slice) : new TextDecoder('utf-8', { fatal: true }).decode(slice), offset + argument];
    }
    case 4: {
      if (argument > MAX_ITEMS) throw fail('bad_cbor');
      const out = [];
      for (let i = 0; i < argument; i += 1) { const [value, next] = decodeItem(bytes, offset, depth + 1); out.push(value); offset = next; }
      return [out, offset];
    }
    case 5: {
      if (argument > MAX_ITEMS) throw fail('bad_cbor');
      const out = new Map();
      for (let i = 0; i < argument; i += 1) {
        const [key, afterKey] = decodeItem(bytes, offset, depth + 1);
        const [value, next] = decodeItem(bytes, afterKey, depth + 1);
        out.set(key, value); offset = next;
      }
      return [out, offset];
    }
    default: throw fail('bad_cbor');
  }
}

/** Decode exactly one CBOR item; trailing bytes are an error. */
export function cborDecode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || []);
  const [value, offset] = decodeItem(bytes, 0, 0);
  if (offset !== bytes.length) throw fail('bad_cbor');
  return value;
}

function head(major, argument) {
  const prefix = major << 5;
  if (argument < 24) return [prefix | argument];
  if (argument < 0x100) return [prefix | 24, argument];
  if (argument < 0x10000) return [prefix | 25, argument >> 8, argument & 0xff];
  if (argument < 0x100000000) return [prefix | 26, argument >>> 24, (argument >> 16) & 0xff, (argument >> 8) & 0xff, argument & 0xff];
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(argument));
  return [prefix | 27, ...bytes];
}

function encodeItem(value, chunks) {
  if (value === null) { chunks.push([0xf6]); return; }
  if (value === true || value === false) { chunks.push([value ? 0xf5 : 0xf4]); return; }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw fail('bad_cbor_value');
    chunks.push(value >= 0 ? head(0, value) : head(1, -1 - value));
    return;
  }
  if (typeof value === 'string') { const body = new TextEncoder().encode(value); chunks.push(head(3, body.length), body); return; }
  if (value instanceof Uint8Array) { chunks.push(head(2, value.length), value); return; }
  if (Array.isArray(value)) { chunks.push(head(4, value.length)); for (const item of value) encodeItem(item, chunks); return; }
  if (value instanceof Map) {
    chunks.push(head(5, value.size));
    for (const [key, entry] of value) { encodeItem(key, chunks); encodeItem(entry, chunks); }
    return;
  }
  throw fail('bad_cbor_value');
}

/** Encode the supported subset (used for the COSE Sig_structure). */
export function cborEncode(value) {
  const chunks = [];
  encodeItem(value, chunks);
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
  return out;
}
