/**
 * Durable, encrypted record of one copy run, kept in Portabase's private bucket.
 *
 * The manifest holds paths, sizes, hashes, row counts and the run's numbers: never file contents or credentials.
 * It is gzipped and sealed with a random AES-256-GCM key made here; that key leaves this process only as
 * ciphertext from Google KMS, where the attested enclave may encrypt and only the control plane may decrypt.
 * The object path and key are bound together as additional authenticated data, so a file cannot be swapped between
 * runs. Upload failure is reported as manifestSaved=false and never changes the copy's own result.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';

const MANIFEST_VERSION = 1;
export const MANIFEST_ZK_VERSION = 2;
const RUNNER_KEY_RE = /^pbk1_[A-Za-z0-9_-]{43}$/;
const hex = value => (typeof value === 'string' && /^[0-9a-f]{32}$/.test(value) ? value : null);

export function buildRunManifest({ jobId, sourceRef = null, targetRef = null, run, createdAt = new Date().toISOString() }) {
  const details = run?.details || {}, data = run?.manifest || {};
  const objects = Array.isArray(data.objects) ? data.objects : [];
  return {
    manifestVersion: MANIFEST_VERSION, jobId, createdAt, sourceRef, targetRef,
    result: run?.result?.verification === 'match' ? 'match' : 'fail',
    complete: data.complete === true,
    transfer: { databaseBytes: details.dumpStream?.rawBytes ?? null, storageBytes: details.storageBytes ?? null },
    timings: run?.timings || {},
    listing: details.listing || null,
    database: { relationsExpected: details.database?.expected ?? null, relationsMissing: details.database?.missing ?? null,
      rowsSource: details.database?.rows?.sourceTotal ?? null, rowsDestination: details.database?.rows?.destTotal ?? null,
      tablesMismatched: details.database?.rows?.mismatched ?? null, tables: Array.isArray(data.tables) ? data.tables : [] },
    storage: { objectCount: objects.length,
      objects: objects.map(o => ({ bucket: o.bucket, name: o.name, size: o.size ?? null, md5: hex(o.md5) })) },
  };
}

export const manifestAad = ({ bucket, object }) => `pb-manifest:v1:${bucket}/${object}`;
export const manifestZkAad = ({ bucket, object }) => `pb-manifest:v2:${bucket}/${object}`;

function deriveManifestKey(runnerKey) {
  if (typeof runnerKey !== 'string' || !RUNNER_KEY_RE.test(runnerKey)) {
    throw Object.assign(new Error('invalid_runner_key'), { code: 'invalid_runner_key' });
  }
  const raw = Buffer.from(runnerKey.slice(5), 'base64url');
  if (raw.length !== 32) throw Object.assign(new Error('invalid_runner_key'), { code: 'invalid_runner_key' });
  try {
    return createHash('sha256').update('pb-manifest-v2:').update(raw).digest();
  } finally { raw.fill(0); }
}

/**
 * Zero-knowledge v2 manifest envelope: encrypted with a domain-separated key derived from the customer's
 * runnerKey. No KMS wrap is performed, so Portabase's control plane cannot decrypt table or Storage object names.
 */
export function sealRunManifestWithRunnerKey(manifest, target, { runnerKey }) {
  const key = deriveManifestKey(runnerKey);
  const iv = randomBytes(12);
  const aad = manifestZkAad(target);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(aad));
    const ciphertext = Buffer.concat([cipher.update(gzipSync(Buffer.from(JSON.stringify(manifest)))), cipher.final()]);
    return JSON.stringify({
      v: MANIFEST_ZK_VERSION,
      alg: 'runner-key-aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    });
  } finally { key.fill(0); }
}

/** Decrypts a v2 runnerKey-encrypted manifest envelope back to the parsed manifest object. */
export function openRunManifestWithRunnerKey(sealedInput, target, { runnerKey }) {
  const sealed = typeof sealedInput === 'string' ? JSON.parse(sealedInput) : sealedInput;
  if (!sealed || sealed.v !== MANIFEST_ZK_VERSION || sealed.alg !== 'runner-key-aes-256-gcm') {
    throw Object.assign(new Error('manifest_unreadable'), { code: 'manifest_unreadable' });
  }
  const key = deriveManifestKey(runnerKey);
  const aad = manifestZkAad(target);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(sealed.tag, 'base64'));
    const gz = Buffer.concat([decipher.update(Buffer.from(sealed.ciphertext, 'base64')), decipher.final()]);
    return JSON.parse(gunzipSync(gz).toString('utf8'));
  } catch {
    throw Object.assign(new Error('manifest_unreadable'), { code: 'manifest_unreadable' });
  } finally { key.fill(0); }
}

/** { wrappedKey, iv, tag, ciphertext } as a JSON envelope. `wrapKey(dek, aad)` asks KMS; the plain key stays here. */
export async function sealRunManifest(manifest, target, { wrapKey }) {
  const dek = randomBytes(32), iv = randomBytes(12), aad = manifestAad(target);
  try {
    const cipher = createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(Buffer.from(aad));
    const ciphertext = Buffer.concat([cipher.update(gzipSync(Buffer.from(JSON.stringify(manifest)))), cipher.final()]);
    return JSON.stringify({ v: MANIFEST_VERSION, kmsKey: target.kmsKey, wrappedKey: await wrapKey(dek, aad),
      iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') });
  } finally { dek.fill(0); }
}

export function kmsWrapper({ kmsKey, token, fetchImpl }) {
  return async (dek, aad) => {
    const response = await fetchImpl(`https://cloudkms.googleapis.com/v1/${kmsKey}:encrypt`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30_000),
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ plaintext: dek.toString('base64'), additionalAuthenticatedData: Buffer.from(aad).toString('base64') }),
    });
    if (!response.ok) throw Object.assign(new Error('manifest_kms_failed'), { code: 'manifest_kms_failed' });
    const data = await response.json();
    if (typeof data?.ciphertext !== 'string') throw Object.assign(new Error('manifest_kms_failed'), { code: 'manifest_kms_failed' });
    return data.ciphertext;
  };
}

/** Create-only upload: an existing record is never replaced. */
export async function uploadSealedManifest(sealed, { bucket, object }, { token, fetchImpl }) {
  const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(bucket)}/o?uploadType=media&ifGenerationMatch=0&name=${encodeURIComponent(object)}`;
  const response = await fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(120_000),
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: sealed });
  if (!response.ok) throw Object.assign(new Error('manifest_upload_failed'), { code: 'manifest_upload_failed', status: response.status });
}
