/**
 * AWS KMS + S3 bundle store for AWS Nitro Enclaves (scheduled copies, saved
 * sign-ins, and object-picker selections).
 *
 * Security model:
 * - Every KMS GenerateDataKey and Decrypt call attaches an NSM attestation
 *   document (`Recipient`) carrying an ephemeral 2048-bit RSA public key and
 *   binds the bundle AAD in `EncryptionContext`.
 * - The KMS key policy (alias/pb-nitro-schedule) allows GenerateDataKey and
 *   Decrypt ONLY when `kms:RecipientAttestation:PCR0` matches a published
 *   enclave measurement, with an explicit Deny for every other caller.
 * - S3 writes use `IfNoneMatch: '*'` (create-only: never overwrite an existing
 *   bundle). The parent IAM role has s3:GetObject + s3:PutObject on
 *   schedules/* and selections/* only — never s3:DeleteObject, never kms:*.
 * - Bundle deletion (on schedule stop/prune) runs through the launcher's
 *   authenticated /delete-bundle route whose IAM role has s3:DeleteObject on
 *   schedules/* only (never s3:GetObject, never kms:Decrypt).
 */
import { DecryptCommand, GenerateDataKeyCommand } from '@aws-sdk/client-kms';
import { DeleteObjectCommand, GetObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import { openRecipientEnvelope } from './cms-envelope.mjs';
import { generateRecipientKeyPair } from './job-envelope.mjs';

export const AWS_KMS_ARN_RE = /^arn:aws:kms:([a-z]{2}-[a-z]+-\d):\d{12}:(?:key\/[a-f0-9-]{36}|alias\/[A-Za-z0-9/_-]{1,128})$/;
const MAX_BUNDLE_BYTES = 64 * 1024;

const fail = code => Object.assign(new Error(code), { code });
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = text => Buffer.from(String(text || ''), 'base64');

export function kmsRegionFromArn(kmsKey) {
  const match = AWS_KMS_ARN_RE.exec(String(kmsKey || ''));
  return match ? match[1] : null;
}

async function bodyToUtf8(body) {
  if (typeof body === 'string') return body;
  if (Buffer.isBuffer(body) || body instanceof Uint8Array) return Buffer.from(body).toString('utf8');
  if (body && typeof body.transformToString === 'function') return body.transformToString('utf8');
  if (body && typeof body[Symbol.asyncIterator] === 'function') {
    const chunks = [];
    for await (const chunk of body) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return Buffer.concat(chunks).toString('utf8');
  }
  throw fail('schedule_bundle_unreadable');
}

/**
 * Enclave-side AWS KMS + S3 bundle store injected into runEnclaveJob.
 * Both `generateKey` and `unwrapKey` use NSM attestation with ephemeral RSA
 * recipient keys so plaintext DEKs never cross KMS/parent boundaries.
 */
export function createNitroBundleStore({ makeKms, makeS3, requestAttestationImpl, jobId, defaultRegion = 'us-east-1' }) {
  const kmsCache = new Map();
  const s3Cache = new Map();
  const kmsFor = region => {
    if (!kmsCache.has(region)) kmsCache.set(region, makeKms({ region }));
    return kmsCache.get(region);
  };
  const s3For = region => {
    if (!s3Cache.has(region)) s3Cache.set(region, makeS3({ region }));
    return s3Cache.get(region);
  };

  return {
    async generateKey(kmsKey, aad) {
      const region = kmsRegionFromArn(kmsKey);
      if (!region) throw fail('schedule_kms_failed');
      const recipient = generateRecipientKeyPair();
      const attestationDocument = await requestAttestationImpl({
        nonce: new TextEncoder().encode(String(jobId || 'unknown')),
        userData: new TextEncoder().encode('pb-nitro-bundle-wrap'),
        publicKey: recipient.publicKeyDer,
      });
      let out;
      try {
        out = await kmsFor(region).send(new GenerateDataKeyCommand({
          KeyId: kmsKey,
          KeySpec: 'AES_256',
          EncryptionContext: { aad: String(aad) },
          Recipient: { AttestationDocument: attestationDocument, KeyEncryptionAlgorithm: 'RSAES_OAEP_SHA_256' },
        }));
      } catch { throw fail('schedule_kms_failed'); }
      if (!out?.CiphertextBlob || !out?.CiphertextForRecipient) throw fail('schedule_kms_failed');
      let dek;
      try { dek = openRecipientEnvelope(out.CiphertextForRecipient, recipient.privateKey); } catch { throw fail('schedule_kms_failed'); }
      if (dek?.length !== 32) {
        dek?.fill?.(0);
        throw fail('schedule_kms_failed');
      }
      return { dek, wrappedKey: b64(out.CiphertextBlob) };
    },

    async unwrapKey(kmsKey, wrappedKey, aad) {
      const region = kmsRegionFromArn(kmsKey);
      if (!region) throw fail('schedule_kms_failed');
      const recipient = generateRecipientKeyPair();
      const attestationDocument = await requestAttestationImpl({
        nonce: new TextEncoder().encode(String(jobId || 'unknown')),
        userData: new TextEncoder().encode('pb-nitro-bundle-unwrap'),
        publicKey: recipient.publicKeyDer,
      });
      let out;
      try {
        out = await kmsFor(region).send(new DecryptCommand({
          CiphertextBlob: unb64(wrappedKey),
          KeyId: kmsKey,
          EncryptionContext: { aad: String(aad) },
          Recipient: { AttestationDocument: attestationDocument, KeyEncryptionAlgorithm: 'RSAES_OAEP_SHA_256' },
        }));
      } catch { throw fail('schedule_kms_failed'); }
      if (!out?.CiphertextForRecipient) throw fail('schedule_kms_failed');
      let dek;
      try { dek = openRecipientEnvelope(out.CiphertextForRecipient, recipient.privateKey); } catch { throw fail('schedule_kms_failed'); }
      if (dek?.length !== 32) {
        dek?.fill?.(0);
        throw fail('schedule_kms_failed');
      }
      return dek;
    },

    async readObject({ bucket, object, region = defaultRegion }) {
      let out;
      try {
        out = await s3For(region).send(new GetObjectCommand({ Bucket: bucket, Key: object }));
      } catch (error) {
        const status = error?.$metadata?.httpStatusCode;
        if (error?.name === 'NoSuchKey' || error?.Code === 'NoSuchKey' || status === 404) throw fail('schedule_bundle_missing');
        throw fail('schedule_bundle_unreadable');
      }
      const text = await bodyToUtf8(out?.Body);
      if (Buffer.byteLength(text, 'utf8') > MAX_BUNDLE_BYTES) throw fail('schedule_bundle_corrupt');
      return text;
    },

    async writeObject(text, { bucket, object, region = defaultRegion }) {
      try {
        await s3For(region).send(new PutObjectCommand({
          Bucket: bucket,
          Key: object,
          Body: text,
          ContentType: 'application/json',
          IfNoneMatch: '*',
        }));
      } catch { throw fail('schedule_bundle_write_failed'); }
    },
  };
}

/** Launcher-side ciphertext deletion (S3 DeleteObject; 404/NoSuchKey counts as deleted). */
export async function deleteNitroBundleObject({ s3, bucket, object }) {
  try {
    await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: object }));
  } catch (error) {
    const status = error?.$metadata?.httpStatusCode;
    if (error?.name === 'NoSuchKey' || error?.Code === 'NoSuchKey' || status === 404) return;
    throw fail('schedule_delete_failed');
  }
}
