/**
 * Job-secret envelope: how the job secret reaches ONLY the measured enclave.
 *
 * Seal (launcher): KMS GenerateDataKey under the regional job key -> AES-256-GCM
 * encrypt the job secret JSON with jobId as AAD -> envelope
 * {v, jobId, wrappedDek, iv, ciphertext} is public-safe to hand to the parent.
 * Open (enclave): KMS Decrypt with a Recipient attestation document carrying
 * the enclave's ephemeral RSA public key. The KMS key policy requires the
 * attestation PCR0 to equal the published enclave image, and KMS returns the
 * data key encrypted to that RSA key -- so the parent, the launcher after
 * launch, and anyone holding the envelope still cannot read the secret.
 * Plaintext keys are zeroed as soon as they have done their job.
 */
import { createCipheriv, createDecipheriv, generateKeyPairSync } from 'node:crypto';
import { DecryptCommand, GenerateDataKeyCommand } from '@aws-sdk/client-kms';
import { openRecipientEnvelope } from './cms-envelope.mjs';

const fail = code => Object.assign(new Error(code), { code });
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = text => Buffer.from(String(text || ''), 'base64');
const aadFor = jobId => Buffer.from(`pb-nitro-job:v1:${jobId}`, 'utf8');

export function aesGcmSeal(plaintext, key, jobId) {
  const iv = Buffer.alloc(12);
  globalThis.crypto.getRandomValues(iv);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadFor(jobId));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { iv: b64(iv), ciphertext: b64(ciphertext) };
}

export function aesGcmOpen({ iv, ciphertext }, key, jobId) {
  const raw = unb64(ciphertext);
  if (raw.length < 17) throw fail('bad_job_envelope');
  const decipher = createDecipheriv('aes-256-gcm', key, unb64(iv));
  decipher.setAAD(aadFor(jobId));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
}

/** Launcher side: wrap a fresh data key with KMS and seal the job secret. */
export async function sealJobEnvelope({ kms, keyId, jobId, secretText }) {
  if (!keyId || !jobId || typeof secretText !== 'string' || !secretText) throw fail('bad_job_envelope_input');
  const generated = await kms.send(new GenerateDataKeyCommand({ KeyId: keyId, KeySpec: 'AES_256' }));
  if (!generated?.Plaintext || !generated?.CiphertextBlob) throw fail('kms_generate_failed');
  const dek = Buffer.from(generated.Plaintext);
  try {
    const sealed = aesGcmSeal(Buffer.from(secretText, 'utf8'), dek, jobId);
    return { v: 1, jobId, keyId, wrappedDek: b64(generated.CiphertextBlob), ...sealed };
  } finally { dek.fill(0); }
}

/** Enclave side: the RSA key whose public half rides in the attestation doc. */
export function generateRecipientKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { publicKeyDer: publicKey.export({ type: 'spki', format: 'der' }), privateKey };
}

/** Enclave side: KMS Decrypt gated by attestation, then open the envelope. */
export async function openJobEnvelope({ kms, envelope, attestationDocument, privateKey }) {
  if (envelope?.v !== 1 || !envelope.jobId || !envelope.wrappedDek) throw fail('bad_job_envelope');
  const decrypted = await kms.send(new DecryptCommand({
    CiphertextBlob: unb64(envelope.wrappedDek),
    KeyId: envelope.keyId,
    Recipient: { AttestationDocument: attestationDocument, KeyEncryptionAlgorithm: 'RSAES_OAEP_SHA_256' },
  }));
  if (!decrypted?.CiphertextForRecipient) throw fail('kms_attested_decrypt_failed');
  // KMS answers an attested caller with a CMS EnvelopedData, not a bare RSA block.
  const dek = openRecipientEnvelope(decrypted.CiphertextForRecipient, privateKey);
  try {
    return aesGcmOpen(envelope, dek, envelope.jobId).toString('utf8');
  } finally { dek.fill(0); }
}
