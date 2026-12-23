/**
 * AWS Nitro Enclaves attestation verification (browser + Node, WebCrypto).
 *
 * A Nitro attestation document is a COSE_Sign1 over a CBOR map
 * {module_id, digest:"SHA384", timestamp, pcrs, certificate, cabundle,
 * public_key?, user_data?, nonce?} signed by the Nitro PKI. Verification
 * here is deliberately independent of AWS SDKs:
 *   1. cabundle[0] must byte-match the pinned AWS Nitro Root G1 cert
 *      (SHA-256 fingerprint below; cert ships in cloud/nitro/).
 *   2. Each cabundle certificate must sign the next, and the last must
 *      sign the document certificate (P-384 / SHA-384 throughout).
 *      Every certificate must be within its validity dates at the time the
 *      document was signed (which step 4 holds to within minutes of now).
 *   3. The document certificate key must verify the COSE signature.
 *   4. Policy: digest, timestamp freshness, caller nonce, and PCR values
 *      (PCR0 = enclave image measurement the customer allows).
 * ASN.1 handling is a minimal DER walk to extract TBS bytes, the
 * subjectPublicKeyInfo and the signature -- enough for P-384 chains,
 * nothing more. Anything unexpected rejects; there are no fallbacks.
 */
import { cborDecode, cborEncode } from './nitro-cbor.js';

const fail = code => Object.assign(new Error(code), { code });

/** SHA-256 of the DER AWS Nitro Enclaves Root G1 certificate
 *  (https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip,
 *  fetched and hashed 2026-12-17; cert copy in cloud/nitro/aws-nitro-root-g1.pem). */
export const NITRO_ROOT_G1_SHA256 = '641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b';

/**
 * The nonce placed in the attestation document: SHA-256 of the dot-joined
 * binding nonces (enclave key hash, receipt signer hash, job hash). The
 * full list also travels in user_data JSON {aud, nonces:[...]} so the
 * browser checks every binding, exactly as with Google eat_nonce lists.
 */
export async function nitroBindingNonce(nonces, cryptoImpl) {
  const joined = new TextEncoder().encode((nonces || []).join('.'));
  return new Uint8Array(await subtleOf(cryptoImpl).digest('SHA-256', joined));
}

/** Pack the user_data JSON our token provider asks the hypervisor to sign. */
export function nitroUserData(audience, nonces) {
  return new TextEncoder().encode(JSON.stringify({ aud: audience, nonces: [...(nonces || [])] }));
}

/** Parse user_data back; throws on anything but {aud, nonces:[string]}. */
export function parseNitroUserData(bytes) {
  if (!bytes) throw fail('bad_attestation_user_data');
  let value;
  try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { throw fail('bad_attestation_user_data'); }
  if (!value || typeof value.aud !== 'string' || !Array.isArray(value.nonces) || value.nonces.some(nonce => typeof nonce !== 'string')) throw fail('bad_attestation_user_data');
  return value;
}

const subtleOf = cryptoImpl => {
  const cryptoObject = cryptoImpl || globalThis.crypto;
  if (!cryptoObject?.subtle) throw fail('webcrypto_unavailable');
  return cryptoObject.subtle;
};

export const bytesToHex = bytes => [...new Uint8Array(bytes || [])].map(byte => byte.toString(16).padStart(2, '0')).join('');
export const sha256Hex = async (bytes, cryptoImpl) => bytesToHex(await subtleOf(cryptoImpl).digest('SHA-256', bytes));

const equalBytes = (a, b) => {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
};

/* ---------------- COSE / attestation document parsing ---------------- */

export function parseAttestationDocument(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || []);
  if (!bytes.length || bytes.length > 1024 * 1024) throw fail('bad_attestation_document');
  const cose = cborDecode(bytes);
  if (!Array.isArray(cose) || cose.length !== 4) throw fail('bad_attestation_document');
  const [protectedHeader, , payload, signature] = cose;
  if (!(protectedHeader instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) throw fail('bad_attestation_document');
  const doc = cborDecode(payload);
  if (!(doc instanceof Map)) throw fail('bad_attestation_document');
  const pcrsRaw = doc.get('pcrs');
  if (!(pcrsRaw instanceof Map)) throw fail('bad_attestation_document');
  const pcrs = {};
  for (const [index, value] of pcrsRaw) {
    if (!Number.isSafeInteger(index) || !(value instanceof Uint8Array)) throw fail('bad_attestation_document');
    pcrs[index] = bytesToHex(value);
  }
  const certificate = doc.get('certificate');
  const cabundle = doc.get('cabundle');
  if (!(certificate instanceof Uint8Array) || !Array.isArray(cabundle) || !cabundle.length
    || cabundle.some(cert => !(cert instanceof Uint8Array))) throw fail('bad_attestation_document');
  return {
    moduleId: doc.get('module_id'),
    digest: doc.get('digest'),
    timestamp: doc.get('timestamp'),
    pcrs,
    certificate,
    cabundle,
    publicKey: doc.get('public_key') || null,
    userData: doc.get('user_data') || null,
    nonce: doc.get('nonce') || null,
    protectedHeader,
    payload,
    signature,
  };
}

/* ---------------- minimal DER / X.509 walk ---------------- */

function readTlv(bytes, offset) {
  if (offset + 2 > bytes.length) throw fail('bad_certificate');
  const tag = bytes[offset];
  let cursor = offset + 1;
  let length = bytes[cursor];
  cursor += 1;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || cursor + count > bytes.length) throw fail('bad_certificate');
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[cursor + i];
    cursor += count;
  }
  if (cursor + length > bytes.length) throw fail('bad_certificate');
  return { tag, contentStart: cursor, contentEnd: cursor + length, rawStart: offset, rawEnd: cursor + length };
}

function childrenOf(bytes, tlv) {
  const out = [];
  let cursor = tlv.contentStart;
  while (cursor < tlv.contentEnd) {
    const child = readTlv(bytes, cursor);
    out.push(child);
    cursor = child.rawEnd;
  }
  if (cursor !== tlv.contentEnd) throw fail('bad_certificate');
  return out;
}

/** X.509 Time (UTCTime or GeneralizedTime, always UTC with seconds) as ms since the epoch. */
function readTime(bytes, tlv) {
  const text = String.fromCharCode(...bytes.subarray(tlv.contentStart, tlv.contentEnd));
  const match = tlv.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
    : tlv.tag === 0x18 ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text) : null;
  if (!match) throw fail('bad_certificate');
  const [yearDigits, month, day, hour, minute, second] = match.slice(1).map(Number);
  const year = tlv.tag === 0x17 ? yearDigits + (yearDigits >= 50 ? 1900 : 2000) : yearDigits; // RFC 5280 4.1.2.5.1
  return Date.UTC(year, month - 1, day, hour, minute, second);
}

/** Split a DER certificate into TBS bytes, SPKI bytes, DER signature and validity dates (ms). */
export function splitCertificate(der) {
  const bytes = der instanceof Uint8Array ? der : new Uint8Array(der || []);
  const outer = readTlv(bytes, 0);
  if (outer.tag !== 0x30 || outer.rawEnd !== bytes.length) throw fail('bad_certificate');
  const parts = childrenOf(bytes, outer);
  if (parts.length !== 3) throw fail('bad_certificate');
  const [tbs, , signatureBitString] = parts;
  if (signatureBitString.tag !== 0x03 || bytes[signatureBitString.contentStart] !== 0) throw fail('bad_certificate');
  const tbsChildren = childrenOf(bytes, tbs);
  const hasVersion = tbsChildren[0]?.tag === 0xa0;
  const spkiIndex = hasVersion ? 6 : 5;
  const spki = tbsChildren[spkiIndex];
  if (!spki || spki.tag !== 0x30) throw fail('bad_certificate');
  const validity = tbsChildren[spkiIndex - 2];
  if (validity?.tag !== 0x30) throw fail('bad_certificate');
  const [notBefore, notAfter] = childrenOf(bytes, validity);
  if (!notBefore || !notAfter) throw fail('bad_certificate');
  return {
    tbsBytes: bytes.subarray(tbs.rawStart, tbs.rawEnd),
    spkiBytes: bytes.subarray(spki.rawStart, spki.rawEnd),
    signatureDer: bytes.subarray(signatureBitString.contentStart + 1, signatureBitString.contentEnd),
    notBefore: readTime(bytes, notBefore),
    notAfter: readTime(bytes, notAfter),
  };
}

/** DER ECDSA signature -> raw r||s (P-384 limb size) for WebCrypto. */
export function ecdsaDerToRaw(signatureDer, limbBytes = 48) {
  const outer = readTlv(signatureDer, 0);
  if (outer.tag !== 0x30) throw fail('bad_certificate');
  const [r, s] = childrenOf(signatureDer, outer);
  if (!r || !s || r.tag !== 0x02 || s.tag !== 0x02) throw fail('bad_certificate');
  const limb = tlv => {
    let value = signatureDer.subarray(tlv.contentStart, tlv.contentEnd);
    while (value.length > limbBytes && value[0] === 0) value = value.subarray(1);
    if (value.length > limbBytes) throw fail('bad_certificate');
    const out = new Uint8Array(limbBytes);
    out.set(value, limbBytes - value.length);
    return out;
  };
  return new Uint8Array([...limb(r), ...limb(s)]);
}

async function verifyP384(spkiBytes, rawSignature, data, cryptoImpl) {
  const subtle = subtleOf(cryptoImpl);
  const key = await subtle.importKey('spki', spkiBytes, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, rawSignature, data);
}

/** Verify cabundle(root..) chain into the leaf, root pinned by fingerprint, every certificate in date at `at` (ms). */
export async function verifyCertificateChain({ certificate, cabundle, at = Date.now(), rootFingerprintSha256 = NITRO_ROOT_G1_SHA256, cryptoImpl } = {}) {
  if (!Array.isArray(cabundle) || !cabundle.length) throw fail('bad_certificate_chain');
  const rootFingerprint = await sha256Hex(cabundle[0], cryptoImpl);
  if (rootFingerprint !== String(rootFingerprintSha256).toLowerCase()) throw fail('unpinned_root');
  const chain = [...cabundle, certificate];
  for (const der of chain) {
    const { notBefore, notAfter } = splitCertificate(der);
    if (!(at >= notBefore && at <= notAfter)) throw fail('certificate_not_in_date');
  }
  for (let i = 0; i + 1 < chain.length; i += 1) {
    const issuer = splitCertificate(chain[i]);
    const issued = splitCertificate(chain[i + 1]);
    const ok = await verifyP384(issuer.spkiBytes, ecdsaDerToRaw(issued.signatureDer), issued.tbsBytes, cryptoImpl);
    if (!ok) throw fail('bad_certificate_chain');
  }
  return splitCertificate(certificate).spkiBytes;
}

/* ---------------- full verification ---------------- */

export function coseSigStructure(protectedHeader, payload) {
  return cborEncode(['Signature1', protectedHeader, new Uint8Array(0), payload]);
}

/**
 * Verify an attestation document end to end.
 * options: expectedPcrs {0:'hex',...} (PCR0 required), nonce (Uint8Array,
 * required), now (ms epoch), maxAgeMs, rootFingerprintSha256, cryptoImpl.
 * Returns the parsed document on success; throws coded errors otherwise.
 */
export async function verifyNitroAttestation(documentBytes, { expectedPcrs, nonce, now = Date.now(), maxAgeMs = 3 * 60 * 1000, rootFingerprintSha256, cryptoImpl } = {}) {
  const doc = parseAttestationDocument(documentBytes);
  if (doc.digest !== 'SHA384') throw fail('bad_attestation_digest');
  if (!Number.isSafeInteger(doc.timestamp) || Math.abs(now - doc.timestamp) > maxAgeMs) throw fail('attestation_stale');
  if (!nonce || !equalBytes(new Uint8Array(nonce), doc.nonce || new Uint8Array(0))) throw fail('attestation_nonce_mismatch');
  if (!expectedPcrs || typeof expectedPcrs[0] !== 'string') throw fail('pcr0_required');
  for (const [index, expected] of Object.entries(expectedPcrs)) {
    if (doc.pcrs[index] !== String(expected).toLowerCase()) throw fail('pcr_mismatch');
  }
  const leafSpki = await verifyCertificateChain({ certificate: doc.certificate, cabundle: doc.cabundle, at: doc.timestamp, rootFingerprintSha256, cryptoImpl });
  const ok = await verifyP384(leafSpki, doc.signature, coseSigStructure(doc.protectedHeader, doc.payload), cryptoImpl);
  if (!ok) throw fail('bad_attestation_signature');
  return doc;
}
