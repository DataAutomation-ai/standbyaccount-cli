/**
 * Confidential key hand-off (browser <-> attested GCP runner). Isomorphic: WebCrypto only,
 * runs unchanged in the browser and in Node >= 20 (globalThis.crypto.subtle).
 *
 * Flow
 *   runner: ECDH P-256 keypair in memory -> attestation token whose eat_nonce contains
 *           keyNonce(pubkey) = hex sha256("portabase-keyhandoff-v1" || pubkeyRaw) -> publish {token, pubkey}
 *           through the Portabase relay (the relay only ever stores public data + ciphertext).
 *   browser: verifyHandoffSession() (Google RS256 signature against the JWKS, issuer, audience,
 *           expiry, hardware/SEV/TDX claims, secure boot, debug off, swname CONFIDENTIAL_SPACE,
 *           support_attributes STABLE, pinned image digest, nonce == pubkey hash, receipt-signing key
 *           nonce, job nonce == hash of the job the customer configured). Production refuses
 *           plain Confidential VM (gotpm) tokens: they do not identify the image.
 *           Any failure throws, so nothing is sent. Then sealToEnclave(): ephemeral ECDH P-256 +
 *           HKDF-SHA256 + AES-256-GCM, bound to runId and the attested pubkey via AAD.
 *   runner: openAsEnclave() in memory only, then a signed receipt for the box it consumed.
 *
 * Artifacts (manifests, run log) are sealed with the customer's capsule passphrase
 * (sealWithPassphrase / openWithPassphrase), so one durable key opens everything.
 */

import { nitroBindingNonce, parseAttestationDocument, parseNitroUserData, verifyNitroAttestation } from './nitro-attestation.js';

export const HANDOFF_SUITE = 'P256-HKDF-SHA256-A256GCM';
export const NITRO_TOKEN_PREFIX = 'nitro1.';
export const HANDOFF_VERSION = 1;
export const HANDOFF_LABEL = 'portabase-keyhandoff-v1';
export const ISSUER = 'https://confidentialcomputing.googleapis.com';
export const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
export const PASSPHRASE_SEAL_FORMAT = 'portabase-passphrase-seal-v1';
export const PASSPHRASE_SEAL_ITERATIONS = 600000;
const CLOCK_SKEW_SECONDS = 60;
const RAW_P256_BYTES = 65;

/**
 * Attestation policies. Only `confidential-space` attests WHICH image runs (container image_digest,
 * pinned by the browser), so it is the only profile accepted in production.
 */
export const ATTESTATION_PROFILES = Object.freeze({
  // AWS Nitro Enclaves: the hypervisor-signed attestation document attests
  // WHICH image runs (PCR0, pinned by the browser) and AWS KMS releases the
  // job key only to that image. Production-equal to confidential-space.
  'nitro-enclave': Object.freeze({
    nitro: true,
    requireImageDigest: false,
    requirePcr0: true,
    production: true,
  }),
  'confidential-space': Object.freeze({
    hwmodels: ['GCP_AMD_SEV', 'GCP_AMD_SEV_SNP', 'GCP_INTEL_TDX'],
    swname: 'CONFIDENTIAL_SPACE',
    requireImageDigest: true,
    requireDbgstat: true,
    requireStableSupport: true,
    production: true,
  }),
  // DEV/TEST ONLY, operator-trusted. Plain Confidential VM (go-tpm-tools token): proves that SOME
  // SEV/TDX VM holds the key, not which code runs on it. Anyone who can boot a CVM with modified
  // guest code gets a valid token. Refused unless the caller passes mode: 'dev'.
  'confidential-vm': Object.freeze({
    hwmodels: ['GCP_AMD_SEV', 'GCP_AMD_SEV_SNP', 'GCP_INTEL_TDX'],
    swname: 'GCE',
    requireImageDigest: false,
    // Plain Confidential VM tokens (gotpm, swname=GCE) carry no dbgstat claim (seen live 2026-11-02).
    // Debug state is then not attested; if the claim is present it must still be disabled.
    requireDbgstat: false,
    requireStableSupport: false,
    production: false,
    operatorTrusted: true,
  }),
});
export const DEFAULT_PROFILE = 'confidential-space';

/** Profiles a caller may offer: production ones only, unless mode === 'dev'. */
export function availableProfiles({ mode = 'production' } = {}) {
  return Object.keys(ATTESTATION_PROFILES).filter(p => mode === 'dev' || ATTESTATION_PROFILES[p].production);
}

const fail = (code, detail) => { throw Object.assign(new Error(detail ? `${code}: ${detail}` : code), { code }); };
const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) fail('webcrypto_unavailable');
  return s;
};
const te = new TextEncoder();
const td = new TextDecoder();

export function toB64url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function fromB64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) fail('invalid_base64url');
  const b = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
export async function sha256Hex(bytes) { return hex(await subtle().digest('SHA-256', bytes)); }

/** Nonce that binds the attestation token to a receipt-signing public key (distinct label from the ECDH key). */
export async function signingKeyNonce(publicKeyRaw) {
  return sha256Hex(concat(te.encode(`${HANDOFF_LABEL}|receipt-signing-key|`), asPublicKeyRaw(publicKeyRaw)));
}

/** Deterministic JSON: object keys sorted at every depth, undefined members dropped (as JSON.stringify does). */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(v => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).filter(k => value[k] !== undefined).sort()
      .map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

/**
 * The customer-configured part of a runner job: what to back up and where it goes. Operator plumbing
 * (nonce, release, secretEnv, spool, report, handoff) is excluded; the runId is already in the box AAD.
 */
export function jobSpec(job) {
  if (!job || typeof job !== 'object' || !job.config || typeof job.config !== 'object') fail('invalid_job_spec');
  return { version: job.version, type: job.type, config: job.config, payload: job.payload || {} };
}

/** Nonce that binds the attestation token to the job spec the runner actually loaded (64 hex chars). */
export async function jobNonce(job) {
  return sha256Hex(te.encode(`${HANDOFF_LABEL}|job|${canonicalJson(jobSpec(job))}`));
}

/** Nonce that binds the attestation token to this exact public key (64 hex chars: fits 10..74). */
export async function keyNonce(publicKeyRaw) {
  const raw = asPublicKeyRaw(publicKeyRaw);
  return sha256Hex(concat(te.encode(`${HANDOFF_LABEL}|pubkey|`), raw));
}

function asPublicKeyRaw(value) {
  const raw = typeof value === 'string' ? fromB64url(value) : value;
  if (!(raw instanceof Uint8Array) || raw.length !== RAW_P256_BYTES || raw[0] !== 0x04) fail('invalid_enclave_pubkey');
  return raw;
}

// ---------------------------------------------------------------- enclave key

/** Runner side: non-extractable private key, raw (65-byte uncompressed) public key. */
export async function generateEnclaveKeyPair() {
  const pair = await subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const publicKeyRaw = new Uint8Array(await subtle().exportKey('raw', pair.publicKey));
  return { privateKey: pair.privateKey, publicKeyRaw, publicKey: toB64url(publicKeyRaw), nonce: await keyNonce(publicKeyRaw) };
}

/** Runner side: ECDSA P-256 receipt-signing key, bound into the attestation as a second eat_nonce. */
export async function generateReceiptSigner() {
  const pair = await subtle().generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const publicKeyRaw = new Uint8Array(await subtle().exportKey('raw', pair.publicKey));
  return { privateKey: pair.privateKey, publicKeyRaw, publicKey: toB64url(publicKeyRaw), nonce: await signingKeyNonce(publicKeyRaw) };
}

/** sha256 over the canonical (sorted-key JSON) box: identifies exactly which ciphertext was sent/consumed. */
export async function boxHash(box) {
  const canonical = JSON.stringify(Object.fromEntries(Object.keys(box).sort().map(k => [k, box[k]])));
  return sha256Hex(te.encode(canonical));
}
const receiptBytes = r => te.encode(`${HANDOFF_LABEL}|receipt|${r.runId}|${r.enclaveKeyHash}|${r.boxSha256}`);

/** Runner side: receipt for the box it consumed, signed with the attested receipt key. */
export async function signReceipt(box, signer, { runId }) {
  const receipt = { runId, enclaveKeyHash: box.enclaveKeyHash, boxSha256: await boxHash(box) };
  const sig = await subtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, signer.privateKey, receiptBytes(receipt));
  return { ...receipt, signature: toB64url(sig) };
}

/**
 * Signature-only check (also used by the relay): true iff `receipt` is signed by `signingKey`.
 * Never throws on malformed input.
 */
export async function receiptSignatureValid(receipt, signingKey) {
  try {
    if (!receipt || typeof receipt !== 'object' || typeof receipt.signature !== 'string') return false;
    const pub = await subtle().importKey('raw', asPublicKeyRaw(signingKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await subtle().verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, fromB64url(receipt.signature), receiptBytes(receipt));
  } catch { return false; }
}

/**
 * Browser side. Verifies the receipt signature with the attested signing key and that it names the box we sent.
 * Throws receipt_bad_signature / receipt_run_mismatch / receipt_mismatch (a foreign box was consumed).
 */
export async function verifyReceipt(receipt, { signingKey, box, runId }) {
  if (!receipt || typeof receipt !== 'object' || typeof receipt.signature !== 'string') fail('receipt_malformed');
  if (!await receiptSignatureValid(receipt, signingKey)) fail('receipt_bad_signature');
  if (receipt.runId !== runId || receipt.enclaveKeyHash !== box.enclaveKeyHash) fail('receipt_run_mismatch');
  if (receipt.boxSha256 !== await boxHash(box)) fail('receipt_mismatch');
  return true;
}

/**
 * Only "no receipt arrived before the deadline" is not proof of anything. Every other failure means a receipt
 * (or the attested key to check it) could not be verified, which a relay swapping boxes would also produce:
 * the UI must show it as the loud "treat as compromised" warning.
 */
export const isLoudReceiptFailure = error => error?.code !== 'receipt_timeout';

async function deriveAead(privateKey, peerRaw, salt, info) {
  const peer = await subtle().importKey('raw', peerRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await subtle().deriveBits({ name: 'ECDH', public: peer }, privateKey, 256));
  try {
    const ikm = await subtle().importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    return await subtle().deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { shared.fill(0); }
}

export const RUN_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
function assertRunId(runId) { if (typeof runId !== 'string' || !RUN_ID_RE.test(runId)) fail('invalid_run_id'); }
async function aadFor(runId, epk, enclavePub) {
  return te.encode(`${HANDOFF_LABEL}|${HANDOFF_SUITE}|${runId}|${toB64url(epk)}|${await keyNonce(enclavePub)}`);
}

/**
 * Browser side. `secrets` is a plain object ({ capsulePassphrase, credentials }); it is JSON-encoded,
 * encrypted, and the plaintext buffer zeroed. Returns the only thing that leaves the browser.
 */
export async function sealToEnclave(secrets, enclavePublicKey, { runId }) {
  const enclavePub = asPublicKeyRaw(enclavePublicKey);
  assertRunId(runId);
  const eph = await subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epk = new Uint8Array(await subtle().exportKey('raw', eph.publicKey));
  const enclaveKeyHash = await keyNonce(enclavePub);
  const salt = te.encode(`${HANDOFF_LABEL}|salt|${enclaveKeyHash}`);
  const info = concat(te.encode(`${HANDOFF_LABEL}|${HANDOFF_SUITE}|`), epk, enclavePub);
  const key = await deriveAead(eph.privateKey, enclavePub, salt, info);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = te.encode(JSON.stringify(secrets));
  try {
    const ct = await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: await aadFor(runId, epk, enclavePub) }, key, plaintext);
    return { v: HANDOFF_VERSION, suite: HANDOFF_SUITE, runId, enclaveKeyHash, epk: toB64url(epk), iv: toB64url(iv), ciphertext: toB64url(ct) };
  } finally { plaintext.fill(0); }
}

/** Runner side. Returns the decoded secrets object; never logs, never writes. */
export async function openAsEnclave(box, enclave, { runId }) {
  if (!box || box.v !== HANDOFF_VERSION || box.suite !== HANDOFF_SUITE) fail('unsupported_handoff_box');
  if (box.runId !== runId) fail('handoff_run_mismatch');
  if (box.enclaveKeyHash !== enclave.nonce) fail('handoff_key_mismatch');
  const epk = asPublicKeyRaw(box.epk);
  const iv = fromB64url(box.iv);
  const ct = fromB64url(box.ciphertext);
  if (iv.length !== 12 || ct.length < 17) fail('invalid_handoff_box');
  const salt = te.encode(`${HANDOFF_LABEL}|salt|${enclave.nonce}`);
  const info = concat(te.encode(`${HANDOFF_LABEL}|${HANDOFF_SUITE}|`), epk, enclave.publicKeyRaw);
  const key = await deriveAead(enclave.privateKey, epk, salt, info);
  let plain;
  try {
    plain = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: await aadFor(runId, epk, enclave.publicKeyRaw) }, key, ct));
  } catch { fail('handoff_open_failed'); }
  try { return JSON.parse(td.decode(plain)); }
  catch { fail('handoff_open_failed'); }
  finally { plain.fill(0); }
}

// ---------------------------------------------------------------- attestation (browser verifier)

export function decodeJwt(token) {
  if (typeof token !== 'string') fail('invalid_token');
  const parts = token.trim().split('.');
  if (parts.length !== 3) fail('invalid_token');
  try {
    return {
      header: JSON.parse(td.decode(fromB64url(parts[0]))),
      claims: JSON.parse(td.decode(fromB64url(parts[1]))),
      signingInput: te.encode(`${parts[0]}.${parts[1]}`),
      signature: fromB64url(parts[2]),
    };
  } catch { fail('invalid_token'); }
}

/**
 * Google's Confidential Space signing keys (the discovery document's jwks_uri, checked 2026-11-08). Browsers on
 * portabase.dev cannot read the discovery document (no CORS header for us) but can read this address.
 */
export const GOOGLE_CS_JWKS_URI = 'https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com';

export async function fetchGoogleJwks({ fetchImpl = globalThis.fetch } = {}) {
  let uri = GOOGLE_CS_JWKS_URI;
  try {
    const d = await fetchImpl(DISCOVERY_URL, { redirect: 'error' });
    if (d.ok) {
      const { issuer, jwks_uri: found } = await d.json();
      if (issuer !== ISSUER || typeof found !== 'string' || !found.startsWith('https://')) fail('jwks_unavailable');
      uri = found;
    }
  } catch (error) {
    // A browser blocked by CORS gets a TypeError: use the pinned address. A wrong document still fails.
    if (error?.code === 'jwks_unavailable') throw error;
  }
  // A blocked request (network, CORS, or the page's Content-Security-Policy) is a TypeError: report it as such.
  const j = await fetchImpl(uri, { redirect: 'error' }).catch(() => fail('jwks_unavailable'));
  if (!j.ok) fail('jwks_unavailable');
  return j.json();
}

/**
 * Verify an AWS Nitro Enclaves attestation document (token "nitro1.<b64url>")
 * and that its signed user_data binds audience + key/signer/job nonces.
 * Returns a claims-shaped summary so callers stay profile-agnostic.
 */
async function verifyNitro(token, { audience, expectedPcr0s = [], expectedNonce, signingKey, expectedJobNonce, now }) {
  if (typeof token !== 'string' || !token.startsWith(NITRO_TOKEN_PREFIX)) fail('bad_attestation_document');
  const pcr0s = [expectedPcr0s].flat().filter(Boolean).map(value => String(value).toLowerCase());
  if (!pcr0s.length || !pcr0s.every(value => /^[a-f0-9]{96}$/.test(value))) fail('invalid_expected_pcr0');
  const documentBytes = fromB64url(token.slice(NITRO_TOKEN_PREFIX.length));
  const preview = parseAttestationDocument(documentBytes); // untrusted until verified below; only selects the allowed PCR0
  if (!pcr0s.includes(preview.pcrs[0])) fail('bad_image_digest');
  const signed = parseNitroUserData(preview.userData);
  if (signed.aud !== audience) fail('bad_audience');
  const expectedNonces = [expectedNonce, ...(signingKey ? [await signingKeyNonce(signingKey)] : []), ...(expectedJobNonce ? [expectedJobNonce] : [])];
  if (signed.nonces.length !== expectedNonces.length || signed.nonces.some((nonce, index) => nonce !== expectedNonces[index])) fail('bad_nonce');
  const nonce = await nitroBindingNonce(signed.nonces);
  const doc = await verifyNitroAttestation(documentBytes, { expectedPcrs: { 0: preview.pcrs[0] }, nonce, now });
  return { nitro: true, pcr0: doc.pcrs[0], pcrs: doc.pcrs, moduleId: doc.moduleId, timestamp: doc.timestamp };
}

/**
 * Verify a Google Confidential Computing or AWS Nitro Enclaves attestation token and that its nonce binds `publicKey`.
 * Throws on the first failed check. Returns the claims.
 */
export async function verifyAttestation(token, { publicKey, audience, expectedImageDigests = [], expectedPcr0s = [], profile = DEFAULT_PROFILE,
  mode = 'production', signingKey, expectedJob, jwks, fetchImpl, now = Date.now() } = {}) {
  const policy = Object.hasOwn(ATTESTATION_PROFILES, profile) ? ATTESTATION_PROFILES[profile] : null;
  if (!policy) fail('unknown_attestation_profile');
  // Anything but an explicit dev/test opt-in is production.
  if (!policy.production && mode !== 'dev') fail('profile_not_allowed_in_production', profile);
  const expectedJobNonce = expectedJob === undefined ? undefined : await jobNonce(expectedJob);
  if (typeof audience !== 'string' || !audience) fail('invalid_audience');
  const digests = [expectedImageDigests].flat().filter(Boolean);
  if (policy.requireImageDigest && !digests.length) fail('invalid_expected_digest');
  if (!digests.every(d => /^sha256:[a-f0-9]{64}$/.test(d))) fail('invalid_expected_digest');
  const expectedNonce = await keyNonce(publicKey);
  // Migration dispatch: a Nitro token is verified by the Nitro policy when the
  // caller asked for it, or under the default profile while both platforms'
  // published image lists are owner-controlled. An explicitly Google profile
  // ('confidential-vm' dev) never silently accepts a Nitro token.
  const isNitroToken = typeof token === 'string' && token.startsWith(NITRO_TOKEN_PREFIX);
  if (isNitroToken && !policy.nitro && profile !== DEFAULT_PROFILE) fail('profile_mismatch');
  if (isNitroToken) return verifyNitro(token, { audience, expectedPcr0s, expectedNonce, signingKey, expectedJobNonce, now });
  if (policy.nitro) fail('bad_attestation_document');

  const { header, claims, signingInput, signature } = decodeJwt(token);
  if (header.alg !== 'RS256') fail('unsupported_alg');
  const keys = (jwks || await fetchGoogleJwks({ fetchImpl })).keys || [];
  const jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) fail('unknown_signing_key');
  const key = await subtle().importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!await subtle().verify('RSASSA-PKCS1-v1_5', key, signature, signingInput)) fail('bad_signature');

  const s = Math.floor(now / 1000);
  if (claims.iss !== ISSUER) fail('bad_issuer');
  if (![claims.aud].flat().includes(audience)) fail('bad_audience');
  if (!Number.isFinite(claims.exp) || claims.exp + CLOCK_SKEW_SECONDS < s) fail('token_expired');
  if (Number.isFinite(claims.nbf) && claims.nbf - CLOCK_SKEW_SECONDS > s) fail('token_not_yet_valid');
  if (!policy.hwmodels.includes(claims.hwmodel)) fail('bad_hwmodel');
  if (claims.secboot !== true) fail('secure_boot_disabled');
  // Missing dbgstat is tolerated only for the observed shape (plain SEV, swname GCE); SNP/TDX fail closed.
  if ((policy.requireDbgstat || claims.dbgstat !== undefined || claims.hwmodel !== 'GCP_AMD_SEV') && claims.dbgstat !== 'disabled-since-boot') fail('debug_enabled');
  if (claims.swname !== policy.swname) fail('bad_swname');
  if (digests.length && !digests.includes(claims.submods?.container?.image_digest)) fail('bad_image_digest');
  if (policy.requireStableSupport) {
    // Parity with cloud/confidential/attestation.mjs: only a supported (STABLE) Confidential Space image.
    const support = claims.submods?.confidential_space?.support_attributes;
    if (!Array.isArray(support) || !support.includes('STABLE')) fail('unsupported_image');
  }
  const nonces = [claims.eat_nonce].flat();
  if (!nonces.includes(expectedNonce)) fail('bad_nonce');
  if (signingKey && !nonces.includes(await signingKeyNonce(signingKey))) fail('bad_signing_key_nonce');
  // The job (destination, scope) the runner loaded must be the one the customer configured: env overrides
  // such as PORTABASE_JOB_JSON / PORTABASE_JOB_URL keep the image digest but change this nonce.
  if (expectedJobNonce && !nonces.includes(expectedJobNonce)) fail('bad_job_nonce');
  return claims;
}

// ---------------------------------------------------------------- relay client (browser)

/**
 * GET session from relay, verify, seal, POST ciphertext. Refuses to send if any check fails.
 * `expectedJob` is the job the customer configured (see jobSpec); required outside mode 'dev'.
 */
export async function handOffSecrets({ relayUrl, runId, authToken, headers: extraHeaders = {}, secrets, audience, expectedImageDigests, expectedPcr0s, profile, mode, expectedJob, jwks, fetchImpl = globalThis.fetch, now }) {
  if (expectedJob === undefined && mode !== 'dev') fail('job_binding_required');
  if (expectedJob !== undefined) jobSpec(expectedJob);
  const headers = { 'Content-Type': 'application/json', ...extraHeaders, ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}) };
  const base = relayUrl.replace(/\/$/, '');
  const res = await fetchImpl(`${base}?runId=${encodeURIComponent(runId)}`, { headers, redirect: 'error' });
  if (!res.ok) fail('handoff_session_unavailable', `HTTP ${res.status}`);
  const session = await res.json();
  if (session?.suite !== HANDOFF_SUITE || typeof session.token !== 'string' || typeof session.publicKey !== 'string') fail('invalid_handoff_session');
  const signingKey = typeof session.signingKey === 'string' ? session.signingKey : undefined;
  const claims = await verifyAttestation(session.token, { publicKey: session.publicKey, signingKey, expectedJob, audience, expectedImageDigests, expectedPcr0s, profile, mode, jwks, fetchImpl, now });
  // The relay is untrusted: without an attested receipt key it could swap the box undetected. Refuse.
  if (!signingKey) fail('handoff_signing_key_missing');
  const box = await sealToEnclave(secrets, session.publicKey, { runId });
  const post = await fetchImpl(base, { method: 'POST', headers, redirect: 'error', body: JSON.stringify({ action: 'deliver', box }) });
  if (!post.ok) fail('handoff_delivery_failed', `HTTP ${post.status}`);
  return { claims, box, signingKey, receipt: await boxHash(box), enclaveKeyHash: box.enclaveKeyHash };
}

/**
 * After sending: poll the relay for the runner's signed receipt and verify it names OUR box.
 * Resolves true when verified; throws receipt_mismatch / receipt_bad_signature / receipt_unverifiable
 * (all loud, see isLoudReceiptFailure); receipt_timeout if none appears.
 */
export async function confirmReceipt({ relayUrl, runId, authToken, headers: extraHeaders = {}, sent, fetchImpl = globalThis.fetch, pollMs = 3000, timeoutMs = 120000, clock = Date.now }) {
  if (!sent?.signingKey || !sent?.box) fail('receipt_unverifiable', 'no attested signing key for this hand-off');
  const headers = { 'Content-Type': 'application/json', ...extraHeaders, ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}) };
  const url = `${relayUrl.replace(/\/$/, '')}?runId=${encodeURIComponent(runId)}`;
  const deadline = clock() + timeoutMs;
  for (;;) {
    const res = await fetchImpl(url, { headers, redirect: 'error' });
    if (res.ok) {
      const { receipt } = await res.json();
      if (receipt) return verifyReceipt(receipt, { signingKey: sent.signingKey, box: sent.box, runId });
    }
    if (clock() >= deadline) fail('receipt_timeout');
    await new Promise(r => setTimeout(r, pollMs));
  }
}

// ---------------------------------------------------------------- passphrase sealing (artifacts)

async function passphraseKey(passphrase, salt, iterations) {
  if (typeof passphrase !== 'string' || passphrase.length < 16) fail('invalid_capsule_passphrase');
  const base = await subtle().importKey('raw', te.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return subtle().deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Seal bytes (or a string) under the customer passphrase. `label` is authenticated (e.g. 'run.log'). */
export async function sealWithPassphrase(data, passphrase, { label = 'artifact', iterations = PASSPHRASE_SEAL_ITERATIONS } = {}) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await passphraseKey(passphrase, salt, iterations);
  const bytes = typeof data === 'string' ? te.encode(data) : data;
  const aad = te.encode(`${PASSPHRASE_SEAL_FORMAT}|${label}|${iterations}`);
  const ct = await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, bytes);
  return { format: PASSPHRASE_SEAL_FORMAT, label, kdf: 'PBKDF2-SHA256', iterations, cipher: 'AES-256-GCM', salt: toB64url(salt), iv: toB64url(iv), ciphertext: toB64url(ct) };
}

export async function openWithPassphrase(sealed, passphrase) {
  if (!sealed || sealed.format !== PASSPHRASE_SEAL_FORMAT) fail('unsupported_sealed_format');
  if (!Number.isInteger(sealed.iterations) || sealed.iterations < 100000 || sealed.iterations > 5000000) fail('invalid_iterations');
  const key = await passphraseKey(passphrase, fromB64url(sealed.salt), sealed.iterations);
  const aad = te.encode(`${PASSPHRASE_SEAL_FORMAT}|${sealed.label}|${sealed.iterations}`);
  try {
    return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: fromB64url(sealed.iv), additionalData: aad }, key, fromB64url(sealed.ciphertext)));
  } catch { fail('wrong_passphrase_or_tampered'); }
}

/** Map an unsealed Portabase vault payload to the hand-off secrets shape (runner credential allowlist). */
export function vaultToHandoffSecrets(vault) {
  const ref = vault?.projectRef;
  if (!/^[a-z0-9]{20}$/.test(ref || '')) fail('invalid_project_ref');
  const credentials = { SUPABASE_URL: `https://${ref}.supabase.co` };
  if (vault.dbPassword) credentials.SUPABASE_DB_URL = `postgresql://postgres:${encodeURIComponent(vault.dbPassword)}@db.${ref}.supabase.co:5432/postgres`;
  if (vault.supabaseApiKey) credentials.SUPABASE_SERVICE_ROLE_KEY = vault.supabaseApiKey;
  if (vault.supabaseAccessToken) credentials.SUPABASE_ACCESS_TOKEN = vault.supabaseAccessToken;
  if (typeof vault.capsulePassphrase !== 'string' || vault.capsulePassphrase.length < 16) fail('invalid_capsule_passphrase');
  return { capsulePassphrase: vault.capsulePassphrase, credentials };
}

/** Read the current earlySignIns status map ({ source?, target? }) from the relay, or null on network error. */
export async function fetchEarlySignInStatus({ relayUrl, runId, headers = {}, fetchImpl = globalThis.fetch }) {
  const sep = relayUrl.includes('?') ? '&' : '?';
  const res = await fetchImpl(`${relayUrl}${sep}runId=${encodeURIComponent(runId)}`, { method: 'GET', headers }).catch(() => null);
  if (!res?.ok) return null;
  const data = await res.json().catch(() => null);
  return data?.earlySignIns && typeof data.earlySignIns === 'object' ? data.earlySignIns : null;
}

/**
 * Immediate Enclave OAuth Exchange (owner 2026-12-03) + Enclave-Backed Project Picker (owner GO 2026-12-03):
 * Seals a single side's { code, codeVerifier, replyKey? } to the already-verified enclave public key and posts it to the relay's
 * `earlySignIn` slot so the waiting VM exchanges the ~5-minute OAuth code into a live refreshable token immediately
 * and optionally returns the user's Supabase project list encrypted to `replyKey` (`projectsBox`).
 */
export async function deliverEarlySignIn({ relayUrl, runId, headers = {}, side, signIn, publicKey, wantProjects = false, fetchImpl = globalThis.fetch, pollMs = 1500, maxPolls = 30 }) {
  if (!['source', 'target'].includes(side)) fail('invalid_side');
  const replyPair = wantProjects ? await generateEnclaveKeyPair() : null;
  const payload = replyPair ? { ...signIn, replyKey: replyPair.publicKey } : signIn;
  const box = await sealToEnclave(payload, publicKey, { runId });
  const postRes = await fetchImpl(relayUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ action: 'earlySignIn', side, box }),
  });
  if (!postRes.ok) return { ok: false, error: 'early_signin_post_failed' };
  const sep = relayUrl.includes('?') ? '&' : '?';
  for (let i = 0; i < maxPolls; i++) {
    await new Promise(r => setTimeout(r, pollMs));
    const res = await fetchImpl(`${relayUrl}${sep}runId=${encodeURIComponent(runId)}`, { method: 'GET', headers }).catch(() => null);
    if (!res?.ok) continue;
    const data = await res.json().catch(() => null);
    const slot = data?.earlySignIns?.[side];
    if (slot?.status === 'ok') {
      let projects = null;
      if (replyPair && slot.projectsBox) {
        try {
          const opened = await openAsEnclave(slot.projectsBox, replyPair, { runId });
          if (Array.isArray(opened?.projects)) projects = opened.projects;
        } catch { /* ignore decryption error; sign-in itself succeeded */ }
      }
      return { ok: true, ...(projects ? { projects } : {}) };
    }
    if (slot?.status === 'fail') return { ok: false, error: slot.error || 'signin_exchange_failed' };
  }
  return { ok: false, error: 'early_signin_timeout' };
}

/**
 * Sealed lookup (docs/KEY_HANDOFF.md): one read-only question to the attested copier about the projects the customer signed in
 * for ({ kind: 'sizes', side, refs } | { kind: 'features' | 'inventory', side, ref } | { kind: 'bucketFiles', side, ref, bucket, limit }).
 * The question is sealed to the copier's attested key and carries a fresh one-time reply key made here; the answer comes back
 * sealed to that key, so the website relays ciphertext only. Resolves the opened answer ({ ok, ... }); throws on a refusal,
 * a timeout or an answer that cannot be opened. Nothing is stored.
 */
export async function lookupViaCopier({ relayUrl, runId, headers = {}, publicKey, request, fetchImpl = globalThis.fetch, pollMs = 1000, maxPolls = 45 }) {
  const reply = await generateEnclaveKeyPair();
  const idBytes = crypto.getRandomValues(new Uint8Array(18));
  const id = btoa(String.fromCharCode(...idBytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const box = await sealToEnclave({ ...request, replyKey: reply.publicKey }, publicKey, { runId });
  const post = await fetchImpl(relayUrl, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify({ action: 'lookup', id, box }) });
  if (!post.ok) fail('lookup_post_failed');
  const sep = relayUrl.includes('?') ? '&' : '?';
  for (let i = 0; i < maxPolls; i += 1) {
    await new Promise(r => setTimeout(r, pollMs));
    const res = await fetchImpl(`${relayUrl}${sep}runId=${encodeURIComponent(runId)}&lookup=${encodeURIComponent(id)}`, { method: 'GET', headers }).catch(() => null);
    if (!res?.ok) continue;
    const data = await res.json().catch(() => null);
    if (data?.status === 'ok' && data.box) return openAsEnclave(data.box, reply, { runId });
    if (data?.status === 'fail') fail(/^[a-z0-9_]{1,64}$/.test(data.error || '') ? data.error : 'lookup_failed');
  }
  fail('lookup_timeout');
}
