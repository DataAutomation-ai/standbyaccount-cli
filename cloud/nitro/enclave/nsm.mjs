/**
 * Nitro Secure Module (NSM) attestation access from inside the enclave.
 *
 * Node has no AF_VSOCK/NSM ioctl binding, so attestation goes through the
 * `pb-nsm-attest` helper built into the enclave image (Rust source beside
 * this file, on aws-nitro-enclaves-nsm-api). Contract: the helper reads one
 * JSON line on stdin {nonce_b64, user_data_b64, public_key_b64} and writes
 * the base64 attestation document on stdout. Anything else fails closed.
 *
 * Token format toward browsers/launchers: "nitro1." + base64url(document),
 * with user_data = JSON {aud, nonces} and the document nonce =
 * SHA-256(dot-joined nonces) -- see src/lib/nitro-attestation.js.
 */
import { execFile } from 'node:child_process';
import { nitroBindingNonce, nitroUserData } from '../../../src/lib/nitro-attestation.js';

const fail = code => Object.assign(new Error(code), { code });
export const NITRO_TOKEN_PREFIX = 'nitro1.';

const toB64url = bytes => Buffer.from(bytes).toString('base64url');
export const nitroToken = documentBytes => `${NITRO_TOKEN_PREFIX}${toB64url(documentBytes)}`;

/** Ask the NSM helper for one attestation document. */
export function requestAttestation({ nonce, userData, publicKey = null } = {}, { helperPath = process.env.PB_NSM_HELPER || 'pb-nsm-attest', execFileImpl = execFile, timeoutMs = 15_000 } = {}) {
  const request = JSON.stringify({
    nonce_b64: nonce ? Buffer.from(nonce).toString('base64') : null,
    user_data_b64: userData ? Buffer.from(userData).toString('base64') : null,
    public_key_b64: publicKey ? Buffer.from(publicKey).toString('base64') : null,
  });
  return new Promise((resolve, reject) => {
    const child = execFileImpl(helperPath, [], { timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 }, (error, stdout) => {
      if (error) { reject(fail('attestation_unavailable')); return; }
      const document = Buffer.from(String(stdout || '').trim(), 'base64');
      if (!document.length) { reject(fail('attestation_unavailable')); return; }
      resolve(new Uint8Array(document));
    });
    child.stdin?.end(request);
  });
}

/**
 * Token provider with the same shape key-handoff-runner's
 * confidentialSpaceTokenProvider has: (audience, nonces) -> token string.
 * Drop-in for receiveSecrets({ tokenProvider }).
 */
export function nitroTokenProvider({ requestAttestationImpl = requestAttestation } = {}) {
  return async (audience, nonces) => {
    const nonce = await nitroBindingNonce(nonces);
    const document = await requestAttestationImpl({ nonce, userData: nitroUserData(audience, nonces) });
    return nitroToken(document);
  };
}
