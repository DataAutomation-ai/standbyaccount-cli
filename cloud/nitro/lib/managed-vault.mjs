/**
 * StandbyAccount Managed Zero-Knowledge Encrypted S3 Vault (`standby-s3`).
 *
 * Security & business invariants (owner directive 2026-12-23):
 * - Default storage for completed capsules (customer can turn off anytime).
 * - Capsules are AES-256-GCM encrypted strictly INSIDE the measured AWS Nitro
 *   Enclave using the customer's enclave encryption key BEFORE a single byte
 *   is uploaded to S3. StandbyAccount holds ciphertext only and cannot decrypt.
 * - Stored in the same AWS region as the Nitro Enclave (`pb-nitro-vaults-<acct>-<region>`)
 *   via our S3 Gateway VPC Endpoint ($0.00/GB AWS egress).
 * - Rolling retention: up to 100 GB rolling storage OR 30 days, whichever comes first.
 *   - 30-day automatic expiration is enforced by the S3 bucket lifecycle rule.
 *   - 100 GB rolling cap is enforced oldest-first via `enforceManagedVaultQuota`.
 * - Logged-in customers can list, download (short-lived SigV4 presigned GET URL),
 *   delete, or manually restore any stored capsule anytime.
 * - Cross-tenant isolation: every operation validates `accountHash` (32 lowercase hex,
 *   derived server-side from verified JWT) and enforces `key.startsWith('vaults/' + accountHash + '/')`.
 */
import { createHash, createHmac } from 'node:crypto';
import { createReadStream } from 'node:fs';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
} from '@aws-sdk/client-s3';

export const MANAGED_VAULT_MAX_BYTES = 100 * 1024 * 1024 * 1024; // 100 GiB rolling cap
export const MANAGED_VAULT_RETENTION_DAYS = 30;
export const ACCOUNT_HASH_RE = /^[0-9a-f]{32}$/;
export const MANAGED_VAULT_KEY_RE = /^vaults\/([0-9a-f]{32})\/([A-Za-z0-9._-]{4,160}\.pbenc)$/;

const fail = (code, status = 400) => Object.assign(new Error(code), { code, status });
const sha256Hex = data => createHash('sha256').update(data).digest('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();

export const accountHashOf = account => createHash('sha256').update(String(account)).digest('hex').slice(0, 32);
export const managedVaultBucket = (region, accountId = '899867382621') => `pb-nitro-vaults-${accountId}-${region}`;
export const managedVaultPrefix = accountHash => `vaults/${accountHash}/`;

export function assertAccountVaultKey(accountHash, key) {
  if (!ACCOUNT_HASH_RE.test(String(accountHash || ''))) throw fail('invalid_account_hash', 400);
  const m = MANAGED_VAULT_KEY_RE.exec(String(key || ''));
  if (!m || m[1] !== accountHash) throw fail('invalid_vault_key', 400);
  return { accountHash: m[1], filename: m[2], key: m[0] };
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * Pure-crypto AWS SigV4 query-string presigned GET URL for S3 (zero extra deps).
 * Short-lived (default 300s) so logged-in customers can download `.pbenc` ciphertext directly.
 */
export function presignManagedVaultGetUrl({
  region,
  bucket,
  key,
  credentials,
  expiresSeconds = 300,
  filename = null,
  now = new Date(),
}) {
  if (!region || !bucket || !key || !credentials?.accessKeyId || !credentials?.secretAccessKey) {
    throw fail('presign_misconfigured', 500);
  }
  const ttl = Math.max(60, Math.min(900, Math.floor(Number(expiresSeconds) || 300)));
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const host = `${bucket}.s3.${region}.amazonaws.com`;
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const canonicalUri = `/${key.split('/').map(encodeRfc3986).join('/')}`;

  const params = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${credentials.accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(ttl)],
    ['X-Amz-SignedHeaders', 'host'],
  ];
  if (credentials.sessionToken) params.push(['X-Amz-Security-Token', credentials.sessionToken]);
  if (filename) params.push(['response-content-disposition', `attachment; filename="${filename.replace(/[^A-Za-z0-9._-]/g, '_')}"`]);
  params.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const canonicalQuery = params.map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`).join('&');
  const canonicalHeaders = `host:${host}\n`;
  const canonicalRequest = ['GET', canonicalUri, canonicalQuery, canonicalHeaders, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmac(`AWS4${credentials.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, 's3');
  const kSigning = hmac(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  return {
    url: `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    expiresAt: new Date(now.getTime() + ttl * 1000).toISOString(),
  };
}

/** Extract 20-char Supabase source ref from capsule filename (`<ref>-full-...zip.pbenc`). */
function sourceRefFromFilename(name) {
  const m = /^([a-z0-9]{20})-/.exec(String(name || ''));
  return m ? m[1] : null;
}

/** List all encrypted `.pbenc` capsules for one account across all enabled regional vault buckets. */
export async function listManagedVaultCapsules({
  s3ForRegion,
  vaultBucketByRegion,
  accountHash,
  nowMs = Date.now(),
}) {
  if (!ACCOUNT_HASH_RE.test(String(accountHash || ''))) throw fail('invalid_account_hash', 400);
  const prefix = managedVaultPrefix(accountHash);
  const retentionMs = MANAGED_VAULT_RETENTION_DAYS * 24 * 60 * 60 * 1000;
  const capsules = [];

  for (const [region, bucket] of Object.entries(vaultBucketByRegion || {})) {
    if (!bucket) continue;
    const s3 = s3ForRegion(region);
    let continuationToken;
    do {
      let out;
      try {
        out = await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix, ContinuationToken: continuationToken }));
      } catch (error) {
        const status = error?.$metadata?.httpStatusCode;
        if (error?.name === 'NoSuchBucket' || status === 404) break;
        throw fail('vault_list_failed', 502);
      }
      for (const obj of out?.Contents || []) {
        const key = obj?.Key;
        const m = MANAGED_VAULT_KEY_RE.exec(String(key || ''));
        if (!m || m[1] !== accountHash) continue;
        const modifiedMs = obj.LastModified ? new Date(obj.LastModified).getTime() : nowMs;
        const expiresMs = modifiedMs + retentionMs;
        if (expiresMs <= nowMs) continue; // expired (pending S3 lifecycle sweep)
        capsules.push({
          key,
          name: m[2],
          sourceRef: sourceRefFromFilename(m[2]),
          region,
          bucket,
          bytes: Number(obj.Size || 0),
          lastModified: new Date(modifiedMs).toISOString(),
          expiresAt: new Date(expiresMs).toISOString(),
          daysLeft: Math.max(0, Math.ceil((expiresMs - nowMs) / (24 * 60 * 60 * 1000))),
          etag: typeof obj.ETag === 'string' ? obj.ETag.replace(/"/g, '') : null,
          encrypted: true,
        });
      }
      continuationToken = out?.IsTruncated ? out.NextContinuationToken : undefined;
    } while (continuationToken);
  }

  capsules.sort((a, b) => (a.lastModified < b.lastModified ? 1 : a.lastModified > b.lastModified ? -1 : 0));
  const totalBytes = capsules.reduce((sum, c) => sum + c.bytes, 0);
  return {
    provider: 'standby-s3',
    totalBytes,
    maxBytes: MANAGED_VAULT_MAX_BYTES,
    retentionDays: MANAGED_VAULT_RETENTION_DAYS,
    capsules,
  };
}

/**
 * Enforce the 100 GB rolling storage cap for one account across all regions:
 * deletes the OLDEST capsules first until `totalBytes <= maxBytes`.
 */
export async function enforceManagedVaultQuota({
  s3ForRegion,
  vaultBucketByRegion,
  accountHash,
  maxBytes = MANAGED_VAULT_MAX_BYTES,
  nowMs = Date.now(),
}) {
  const listed = await listManagedVaultCapsules({ s3ForRegion, vaultBucketByRegion, accountHash, nowMs });
  let totalBytes = listed.totalBytes;
  const pruned = [];
  if (totalBytes > maxBytes) {
    // Oldest first; keep at least the newest 1 capsule if a single run produced it
    const oldestFirst = [...listed.capsules].reverse();
    for (let i = 0; i < oldestFirst.length - 1 && totalBytes > maxBytes; i++) {
      const cap = oldestFirst[i];
      try {
        await s3ForRegion(cap.region).send(new DeleteObjectCommand({ Bucket: cap.bucket, Key: cap.key }));
        totalBytes -= cap.bytes;
        pruned.push({ key: cap.key, region: cap.region, bytes: cap.bytes });
      } catch { /* retry on next enforcement pass */ }
    }
  }
  return { totalBytes, maxBytes, prunedCount: pruned.length, pruned };
}

/** Delete one customer-owned capsule from StandbyAccount's S3 vault. */
export async function deleteManagedVaultCapsule({ s3, bucket, accountHash, key }) {
  assertAccountVaultKey(accountHash, key);
  try {
    await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: key }));
  } catch (error) {
    const status = error?.$metadata?.httpStatusCode;
    if (error?.name === 'NoSuchKey' || status === 404) return { deleted: true, key };
    throw fail('vault_delete_failed', 502);
  }
  return { deleted: true, key };
}

/**
 * Enclave-side S3 transport for `standby-s3`: uploads encrypted `.pbenc` ciphertext
 * via the regional S3 Gateway VPC Endpoint ($0.00/GB egress) using `IfNoneMatch: '*'`,
 * downloads ciphertext for read-back verification or manual restore, and lists capsules.
 */
export function createEnclaveManagedVaultClient({ s3, bucket, region, prefix, pcr0 = '' }) {
  const cleanPrefix = String(prefix || '').replace(/^\/+/, '');
  return {
    provider: 'standby-s3',
    bucket,
    region,
    prefix: cleanPrefix,
    async probe() {
      // List max 1 object under the customer's prefix to verify S3 endpoint reachability
      await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: cleanPrefix, MaxKeys: 1 }));
      return 'checked';
    },
    async upload({ file, size, name, sha256 = '' }) {
      const key = `${cleanPrefix}${name}`;
      await s3.send(new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: createReadStream(file),
        ContentLength: size,
        ContentType: 'application/octet-stream',
        IfNoneMatch: '*',
        Metadata: {
          encrypted: 'aes-256-gcm',
          ...(pcr0 ? { pcr0: String(pcr0).slice(0, 96) } : {}),
          ...(sha256 ? { 'capsule-sha256': sha256 } : {}),
        },
      }));
      return { provider: 'standby-s3', ref: { bucket, region, key }, name, bytes: size };
    },
    async download({ ref }) {
      const key = typeof ref === 'string' ? ref : ref?.key;
      if (!key || !key.startsWith(cleanPrefix)) throw fail('capsule_not_found', 404);
      const out = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
      if (!out?.Body) throw fail('capsule_not_found', 404);
      return out.Body;
    },
    async head({ key }) {
      if (!key || !key.startsWith(cleanPrefix)) throw fail('capsule_not_found', 404);
      return s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
    },
    async list() {
      const out = await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: cleanPrefix }));
      return (out?.Contents || [])
        .filter(o => typeof o?.Key === 'string' && o.Key.endsWith('.pbenc'))
        .map(o => ({
          name: o.Key.slice(cleanPrefix.length),
          ref: { bucket, region, key: o.Key },
          bytes: Number(o.Size || 0),
          modified: o.LastModified ? new Date(o.LastModified).toISOString() : null,
        }))
        .sort((a, b) => (a.modified < b.modified ? 1 : a.modified > b.modified ? -1 : 0));
    },
  };
}
