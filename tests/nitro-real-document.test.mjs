import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { nitroBindingNonce, parseAttestationDocument, parseNitroUserData, splitCertificate, verifyCertificateChain, verifyNitroAttestation } from '../src/lib/nitro-attestation.js';

// A real document from the Nitro Secure Module of a DEBUG-mode enclave (PCRs all zero, so it opens
// nothing), captured during bring-up on 2026-12-19. It is here because hand-built test documents
// missed what the real one does: the payload is an indefinite-length CBOR map.
const document = new Uint8Array(Buffer.from(readFileSync(new URL('./fixtures/nitro-attestation-debug-enclave.b64', import.meta.url), 'utf8').trim(), 'base64'));

test('real Nitro attestation document: parses, and verifies to the pinned AWS root', async () => {
  const parsed = parseAttestationDocument(document);
  assert.equal(parsed.digest, 'SHA384');
  assert.match(parsed.pcrs[0], /^0{96}$/);
  const signed = parseNitroUserData(parsed.userData);
  assert.deepEqual(signed, { aud: 'pb-nitro-default', nonces: [] });
  const at = Number(parsed.timestamp);
  await verifyNitroAttestation(document, { expectedPcrs: { 0: parsed.pcrs[0] }, nonce: await nitroBindingNonce(signed.nonces), now: at });
  // A published (non-zero) measurement must not accept this debug document.
  await assert.rejects(verifyNitroAttestation(document, { expectedPcrs: { 0: 'ab'.repeat(48) }, nonce: await nitroBindingNonce(signed.nonces), now: at }));
  // One flipped signature byte fails.
  const tampered = Uint8Array.from(document); tampered[tampered.length - 1] ^= 1;
  await assert.rejects(verifyNitroAttestation(tampered, { expectedPcrs: { 0: parsed.pcrs[0] }, nonce: await nitroBindingNonce(signed.nonces), now: at }));
  // A document that is no longer fresh fails.
  await assert.rejects(verifyNitroAttestation(document, { expectedPcrs: { 0: parsed.pcrs[0] }, nonce: await nitroBindingNonce(signed.nonces), now: at + 30 * 24 * 3600 * 1000 }));
});

test('real certificate chain: accepted only between its own dates', async () => {
  const { certificate, cabundle, timestamp } = parseAttestationDocument(document);
  const { notBefore, notAfter } = splitCertificate(certificate);
  // The enclave's own certificate lives for hours, not years.
  assert.ok(notBefore <= timestamp && timestamp <= notAfter && notAfter - notBefore < 24 * 3600 * 1000);
  await verifyCertificateChain({ certificate, cabundle, at: timestamp });
  for (const at of [notAfter + 1000, notBefore - 1000, NaN]) {
    await assert.rejects(verifyCertificateChain({ certificate, cabundle, at }), { code: 'certificate_not_in_date' });
  }
  // An issuer out of date fails the chain as well, not only the leaf.
  const expiredIssuer = Math.min(...cabundle.map(der => splitCertificate(der).notAfter)) + 1000;
  await assert.rejects(verifyCertificateChain({ certificate, cabundle, at: expiredIssuer }), { code: 'certificate_not_in_date' });
});
