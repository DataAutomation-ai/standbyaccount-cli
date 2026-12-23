/**
 * Locker: Portabase-held copy of a project's backup chunks and Storage
 * objects, used by Savings mode to move only changed items on later copies.
 * OFF by default and NOT deployed.
 *
 * Every item and the manifest are AES-256-GCM encrypted on the runner before
 * any backend sees them. Item names are opaque (project hash + md5 or object
 * id), never table, bucket or object names. The key comes from config/env and
 * is never logged, returned or placed in an error.
 *
 * Backends implement put(key, bytes), get(key) → bytes | null, delete(key).
 * - createLocalLockerBackend: runner-local directory (tests, mock).
 * - createGcsLockerBackend: stub for a NON-production GCS bucket. It makes no
 *   infrastructure; see docs/MD5-FANOUT-COPY.md for what it needs.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { assertStagePath, md5Hex, readChunk } from './md5-fanout.mjs';

const MAGIC = Buffer.from('PBL1');
const KEY_RE = /^[a-z0-9]{32}\/(?:manifest|c\/[0-9a-f]{32}|o\/[0-9a-f]{32})$/;
const fail = code => { throw Object.assign(new Error(code), { code }); };

/** 32-byte key from 64 hex chars or base64. The value never appears in errors. */
export function parseLockerKey(value) {
  if (Buffer.isBuffer(value) && value.length === 32) return Buffer.from(value);
  const text = typeof value === 'string' ? value.trim() : '';
  const bytes = /^[0-9a-fA-F]{64}$/.test(text) ? Buffer.from(text, 'hex')
    : /^[A-Za-z0-9+/_-]{43}=?$/.test(text) ? Buffer.from(text, 'base64') : null;
  if (!bytes || bytes.length !== 32) fail('invalid_locker_key');
  return bytes;
}

export function encryptItem(key, aad, plaintext) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), body]);
}

export function decryptItem(key, aad, sealed) {
  if (!Buffer.isBuffer(sealed) || sealed.length < 32 || !sealed.subarray(0, 4).equals(MAGIC)) fail('locker_item_invalid');
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, sealed.subarray(4, 16));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(sealed.subarray(16, 32));
    return Buffer.concat([decipher.update(sealed.subarray(32)), decipher.final()]);
  } catch { fail('locker_item_invalid'); }
}

function checkKey(key) { if (!KEY_RE.test(key)) fail('invalid_locker_item'); return key; }

export function createLocalLockerBackend(directory) {
  assertStagePath(directory);
  return {
    kind: 'local',
    async put(key, bytes) {
      const path = join(directory, checkKey(key));
      await mkdir(dirname(path), { recursive: true, mode: 0o700 });
      const handle = await open(`${path}.part`, 'w', 0o600);
      try { await handle.writeFile(bytes); } finally { await handle.close(); }
      await rename(`${path}.part`, path);
    },
    async get(key) {
      try { return await readFile(join(directory, checkKey(key))); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    },
    async delete(key) { await rm(join(directory, checkKey(key)), { force: true }); },
  };
}

/** Bucket names that look like production are refused outright. */
export function assertNonProductionBucket(bucket) {
  if (typeof bucket !== 'string' || !/^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/.test(bucket)) fail('invalid_locker_bucket');
  if (/(^|[-_.])(prod|production|live)([-_.]|$)/.test(bucket)) fail('production_locker_bucket_refused');
  return bucket;
}

/**
 * GCS JSON API stub. Requires an explicit non-production bucket and an
 * access-token provider (workload identity on the runner). Not deployed and
 * not exercised against real GCS by this repository.
 */
export function createGcsLockerBackend({ bucket, getAccessToken, fetchImpl = globalThis.fetch }) {
  assertNonProductionBucket(bucket);
  if (typeof getAccessToken !== 'function') fail('locker_token_provider_required');
  const call = async (url, options = {}) => {
    try {
      return await fetchImpl(url, { ...options, redirect: 'error',
        headers: { Authorization: `Bearer ${await getAccessToken()}`, ...(options.headers || {}) } });
    } catch {
      // Never surface the token or a fetch cause chain.
      fail('locker_network_error');
    }
  };
  return {
    kind: 'gcs',
    async put(key, bytes) {
      const url = `https://storage.googleapis.com/upload/storage/v1/b/${bucket}/o?uploadType=media&name=${encodeURIComponent(checkKey(key))}`;
      const response = await call(url, { method: 'POST', body: bytes, headers: { 'Content-Type': 'application/octet-stream' } });
      if (!response.ok) fail(`locker_http_${response.status}`);
    },
    async get(key) {
      const url = `https://storage.googleapis.com/storage/v1/b/${bucket}/o/${encodeURIComponent(checkKey(key))}?alt=media`;
      const response = await call(url);
      if (response.status === 404) return null;
      if (!response.ok) fail(`locker_http_${response.status}`);
      return Buffer.from(await response.arrayBuffer());
    },
    async delete(key) {
      const response = await call(`https://storage.googleapis.com/storage/v1/b/${bucket}/o/${encodeURIComponent(checkKey(key))}`, { method: 'DELETE' });
      if (!response.ok && response.status !== 404) fail(`locker_http_${response.status}`);
    },
  };
}

export function lockerProjectKey(projectRef) {
  if (typeof projectRef !== 'string' || !projectRef) fail('locker_project_required');
  return createHash('sha256').update(`portabase-locker\0${projectRef}`).digest('hex').slice(0, 32);
}

const DAY_MS = 86_400_000;
export const MAX_RETENTION_GRACE_DAYS = 90;

/**
 * Retention: the manifest (and the items it references) is kept for the
 * length of the customer's subscription. The subscription end is an INPUT
 * (runner private config / env); this module never reads billing state.
 * retainUntil = subscriptionEnd + graceDays, and it must lie in the future.
 */
export function retentionUntil(subscriptionEnd, { graceDays = 0, now = new Date() } = {}) {
  const end = typeof subscriptionEnd === 'string' && /^\d{4}-\d\d-\d\d(?:T[\d:.]+Z)?$/.test(subscriptionEnd) ? Date.parse(subscriptionEnd) : NaN;
  const grace = typeof graceDays === 'string' && /^\d{1,2}$/.test(graceDays) ? Number(graceDays) : graceDays;
  if (!Number.isSafeInteger(grace) || grace < 0 || grace > MAX_RETENTION_GRACE_DAYS) fail('invalid_locker_retention');
  if (!Number.isFinite(end)) fail('invalid_locker_retention');
  const until = end + grace * DAY_MS;
  if (until <= now.getTime()) fail('locker_retention_expired');
  return new Date(until).toISOString();
}

export function manifestExpired(manifest, now = new Date()) {
  const until = Date.parse(manifest?.retainUntil || '');
  return !Number.isFinite(until) || until <= now.getTime();
}

/**
 * The copy manifest (per-object bucket/name/size/md5, per-chunk
 * index/offset/size/md5) exists only inside the runner: built in memory,
 * persisted only through this locker (encrypted), loaded and decrypted here.
 * It is never part of a job result, telemetry, a log line or a return value
 * of runFanoutCopy.
 */
export function createLocker({ backend, key, projectRef }) {
  const secret = parseLockerKey(key);
  const prefix = lockerProjectKey(projectRef);
  const name = item => `${prefix}/${item}`;
  const put = (item, bytes) => backend.put(name(item), encryptItem(secret, name(item), bytes));
  const get = async item => {
    const sealed = await backend.get(name(item));
    return sealed ? decryptItem(secret, name(item), sealed) : null;
  };
  return Object.freeze({
    /** Load + decrypt. A manifest past retention is deleted and not used. */
    async readManifest({ now = new Date() } = {}) {
      const bytes = await get('manifest');
      if (!bytes) return null;
      const manifest = JSON.parse(bytes.toString('utf8'));
      if (manifestExpired(manifest, now)) {
        await backend.delete?.(name('manifest'));
        return null;
      }
      return manifest;
    },
    async writeManifest(manifest, { now = new Date() } = {}) {
      if (manifestExpired(manifest, now)) fail('locker_retention_required');
      return put('manifest', Buffer.from(JSON.stringify(manifest)));
    },
    putChunk: (md5, bytes) => { if (md5Hex(bytes) !== md5) fail('locker_chunk_digest'); return put(`c/${md5}`, bytes); },
    getChunk: md5 => get(`c/${md5}`),
    putObject: (id, bytes) => put(`o/${id}`, bytes),
    getObject: id => get(`o/${id}`),
  });
}

const chunkMd5s = chunks => (chunks || []).map(chunk => typeof chunk === 'string' ? chunk : chunk.md5);

/** What changed since `previous`: backup chunks by md5, objects by id + md5. */
export function diffManifest(previous, current) {
  const knownChunks = new Set(chunkMd5s(previous?.backup?.chunks));
  const before = previous?.objects || {};
  return {
    changedChunks: [...new Set(chunkMd5s(current.backup.chunks).filter(md5 => !knownChunks.has(md5)))],
    changedObjects: Object.keys(current.objects).filter(id => before[id]?.md5 !== current.objects[id].md5),
    removedObjects: Object.keys(before).filter(id => !current.objects[id]),
  };
}

const planRecord = plan => plan && {
  size: plan.size, sha256: plan.sha256, md5: plan.md5, chunkBytes: plan.chunkBytes,
  chunks: plan.chunks.map(({ index, offset, size, md5 }) => ({ index, offset, size, md5 })),
};

/**
 * Manifest v2: backup-file chunks and transfer (archive) chunks with
 * index/offset/size/md5, every object with bucket/name/size/md5, and the
 * retention horizon.
 */
export function manifestFor({ previous, backupPlan, archivePlan = null, index, retainUntil, now = new Date() }) {
  return {
    schemaVersion: 2,
    generation: (previous?.generation || 0) + 1,
    updatedAt: now.toISOString(),
    retainUntil,
    chunkBytes: backupPlan.chunkBytes,
    backup: planRecord(backupPlan),
    archive: planRecord(archivePlan),
    objects: Object.fromEntries(index.objects.map(o => [o.id, { bucket: o.bucket, name: o.name, size: o.size, md5: o.md5 }])),
  };
}

/**
 * Write new backup chunks and changed objects (all of them on a first copy),
 * then the new manifest. Objects without a staged file are unchanged and are
 * already in the locker.
 */
export async function recordToLocker({ locker, previous, backupPath, backupPlan, archivePlan, index, storageDir, retainUntil }) {
  const manifest = manifestFor({ previous, backupPlan, archivePlan, index, retainUntil });
  const diff = diffManifest(previous, manifest);
  const wanted = new Set(diff.changedChunks);
  for (const chunk of backupPlan.chunks) {
    if (!wanted.delete(chunk.md5)) continue;
    await locker.putChunk(chunk.md5, await readChunk(backupPath, chunk));
  }
  const changed = new Set(diff.changedObjects);
  let objects = 0;
  for (const object of index.objects) {
    if (!object.file || !changed.has(object.id)) continue;
    await locker.putObject(object.id, await readFile(join(storageDir, object.file)));
    objects++;
  }
  await locker.writeManifest(manifest);
  return { chunks: diff.changedChunks.length, objects, generation: manifest.generation };
}
