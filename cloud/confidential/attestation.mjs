/**
 * Confidential Space attestation: fetch a TDX-backed OIDC token from the
 * launcher and verify it (signature + claims) without third-party deps.
 */
import { request } from 'node:http';
import { createPublicKey, verify as verifySignature } from 'node:crypto';

export const TEE_SOCKET = '/run/container_launcher/teeserver.sock';
export const ISSUER = 'https://confidentialcomputing.googleapis.com';
export const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
const CLOCK_SKEW_SECONDS = 60;

const fail = (code, detail) => { throw Object.assign(new Error(detail ? `${code}: ${detail}` : code), { code }); };

/** Confidential Space accepts 1..6 nonces of 10..74 bytes each. */
export function assertNonce(nonce) {
  if (typeof nonce !== 'string' || nonce.length < 10 || nonce.length > 74 || !/^[\x21-\x7e]+$/.test(nonce)) {
    fail('invalid_nonce', 'nonce must be 10-74 printable ASCII characters');
  }
  return nonce;
}

/** `nonces`: one nonce or an array of 1..6; every one ends up in the token's eat_nonce. */
export function getAttestationToken(audience, nonces, { socketPath = TEE_SOCKET } = {}) {
  if (typeof audience !== 'string' || !audience) fail('invalid_audience');
  const list = [nonces].flat();
  if (list.length < 1 || list.length > 6) fail('invalid_nonce', '1-6 nonces');
  list.forEach(assertNonce);
  const body = JSON.stringify({ audience, token_type: 'OIDC', nonces: list });
  return new Promise((resolve, reject) => {
    const req = request({ socketPath, path: '/v1/token', method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8').trim();
        if (res.statusCode !== 200) return reject(Object.assign(new Error(`attestation_token_failed: HTTP ${res.statusCode}`), { code: 'attestation_token_failed' }));
        if (text.split('.').length !== 3) return reject(Object.assign(new Error('attestation_token_malformed'), { code: 'attestation_token_malformed' }));
        resolve(text);
      });
    });
    req.setTimeout(30_000, () => req.destroy(Object.assign(new Error('attestation_token_timeout'), { code: 'attestation_token_timeout' })));
    req.on('error', reject);
    req.end(body);
  });
}

const b64url = part => Buffer.from(part, 'base64url');

export function decodeJwt(token) {
  if (typeof token !== 'string') fail('invalid_token');
  const parts = token.trim().split('.');
  if (parts.length !== 3) fail('invalid_token');
  let header, claims;
  try {
    header = JSON.parse(b64url(parts[0]).toString('utf8'));
    claims = JSON.parse(b64url(parts[1]).toString('utf8'));
  } catch { fail('invalid_token'); }
  return { header, claims, signingInput: Buffer.from(`${parts[0]}.${parts[1]}`), signature: b64url(parts[2]) };
}

export async function fetchJwks({ fetchImpl = globalThis.fetch } = {}) {
  const discovery = await fetchImpl(DISCOVERY_URL, { redirect: 'error' });
  if (!discovery.ok) fail('jwks_unavailable', `discovery HTTP ${discovery.status}`);
  const { jwks_uri: jwksUri, issuer } = await discovery.json();
  if (issuer !== ISSUER || typeof jwksUri !== 'string' || !jwksUri.startsWith('https://')) fail('jwks_unavailable', 'unexpected discovery document');
  const jwks = await fetchImpl(jwksUri, { redirect: 'error' });
  if (!jwks.ok) fail('jwks_unavailable', `jwks HTTP ${jwks.status}`);
  return jwks.json();
}

/**
 * Verify signature and every claim that the enclave's trust depends on.
 * `expectedDigest`: one digest or an allowlist. `nonce`/`nonces`: every one must be in eat_nonce.
 * `jwks` may be injected (tests, offline verification); otherwise fetched from Google.
 */
export async function verifyAttestationToken(token, { expectedDigest, audience, nonce, nonces: required, jwks, fetchImpl, now = Date.now() } = {}) {
  const digests = [expectedDigest].flat().filter(Boolean);
  if (!digests.length || !digests.every(digest => /^sha256:[a-f0-9]{64}$/.test(digest))) fail('invalid_expected_digest');
  if (!audience) fail('invalid_audience');
  const requiredNonces = [...(required || []), ...(nonce ? [nonce] : [])];
  if (!requiredNonces.length) fail('invalid_nonce');
  requiredNonces.forEach(assertNonce);
  const { header, claims, signingInput, signature } = decodeJwt(token);
  if (header.alg !== 'RS256') fail('unsupported_alg', String(header.alg));
  const keys = (jwks || await fetchJwks({ fetchImpl })).keys || [];
  const jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA');
  if (!jwk) fail('unknown_signing_key');
  const publicKey = createPublicKey({ key: { kty: jwk.kty, n: jwk.n, e: jwk.e }, format: 'jwk' });
  if (!verifySignature('RSA-SHA256', signingInput, publicKey, signature)) fail('bad_signature');

  const seconds = Math.floor(now / 1000);
  if (claims.iss !== ISSUER) fail('bad_issuer', String(claims.iss));
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(audience)) fail('bad_audience');
  if (!Number.isFinite(claims.exp) || claims.exp + CLOCK_SKEW_SECONDS < seconds) fail('token_expired');
  if (Number.isFinite(claims.nbf) && claims.nbf - CLOCK_SKEW_SECONDS > seconds) fail('token_not_yet_valid');
  const nonces = Array.isArray(claims.eat_nonce) ? claims.eat_nonce : [claims.eat_nonce];
  if (!requiredNonces.every(value => nonces.includes(value))) fail('bad_nonce');
  if (claims.hwmodel !== 'GCP_INTEL_TDX') fail('bad_hwmodel', String(claims.hwmodel));
  if (claims.secboot !== true) fail('secure_boot_disabled');
  if (claims.dbgstat !== 'disabled-since-boot') fail('debug_enabled', String(claims.dbgstat));
  if (claims.swname !== 'CONFIDENTIAL_SPACE') fail('bad_swname', String(claims.swname));
  if (!digests.includes(claims.submods?.container?.image_digest)) fail('bad_image_digest', String(claims.submods?.container?.image_digest));
  const support = claims.submods?.confidential_space?.support_attributes;
  if (!Array.isArray(support) || !support.includes('STABLE')) fail('unsupported_image');
  return claims;
}

/** Safe, raw-token-free summary for reports. */
export function summarizeClaims(claims = {}) {
  const container = claims.submods?.container || {};
  return {
    issuer: claims.iss ?? null,
    audience: claims.aud ?? null,
    subject: claims.sub ?? null,
    issuedAt: Number.isFinite(claims.iat) ? new Date(claims.iat * 1000).toISOString() : null,
    expiresAt: Number.isFinite(claims.exp) ? new Date(claims.exp * 1000).toISOString() : null,
    nonces: Array.isArray(claims.eat_nonce) ? claims.eat_nonce : claims.eat_nonce ? [claims.eat_nonce] : [],
    hwmodel: claims.hwmodel ?? null,
    swname: claims.swname ?? null,
    swversion: claims.swversion ?? null,
    secboot: claims.secboot ?? null,
    dbgstat: claims.dbgstat ?? null,
    imageDigest: container.image_digest ?? null,
    imageReference: container.image_reference ?? null,
    restartPolicy: container.restart_policy ?? null,
    supportAttributes: claims.submods?.confidential_space?.support_attributes ?? [],
    gce: claims.submods?.gce ? { projectId: claims.submods.gce.project_id ?? null, zone: claims.submods.gce.zone ?? null,
      instanceName: claims.submods.gce.instance_name ?? null } : null,
  };
}
