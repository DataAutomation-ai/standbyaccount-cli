/**
 * Warm Storage (NOT shipped; off unless PORTABASE_WARM_STORAGE=1).
 *
 * Design (src/data/plan-guide.js WARM_STORAGE): the first escape saves every
 * Supabase Storage object into a runner-side "warm" store. Later escapes list
 * the source, diff the listing against the warm manifest, pull only new or
 * changed objects, and merge them with the warm copy so that every capsule
 * carries the complete object set on its own (no capsule-to-capsule
 * references; that is the different design in PR #81 "Skip unchanged files").
 *
 * The warm store is a small backend interface:
 *   getManifest() -> manifest | null      putManifest(manifest)
 *   hasObject(hash) -> boolean            getObject(hash) -> Buffer
 *   putObject(hash, bytes)                deleteObject(hash)
 * Objects are content-addressed by sha256, so a path never becomes a file name.
 * Only a local-directory backend exists here, and it is for tests only. The
 * production backend (encrypted with the runner's key in a Google Cloud
 * location) is not implemented and no cloud resources are created.
 */
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const fail = code => { throw Object.assign(new Error(code), { code }); };

export const WARM_STORAGE_ENV = 'PORTABASE_WARM_STORAGE';
export const WARM_MANIFEST_KIND = 'portabase-warm-storage';
export const WARM_MANIFEST_VERSION = 1;

/** Disabled by default: only the exact value "1" turns it on. */
export function warmStorageEnabled(env = process.env) {
  return env?.[WARM_STORAGE_ENV] === '1';
}

export const warmKey = object => `${object.bucket}/${object.name}`;
export const contentHash = bytes => createHash('sha256').update(bytes).digest('hex');
const HASH = /^[0-9a-f]{64}$/;

const normEtag = value => (typeof value === 'string' && value ? value.replace(/^W\//, '').replace(/^"|"$/g, '') : null);
const normTime = value => {
  if (!value) return null;
  const t = Date.parse(value);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
};

/** Identity of a listed (or recorded) object: what the diff compares. */
export function objectIdentity(object = {}) {
  const size = Number(object.size);
  return {
    etag: normEtag(object.etag ?? object.eTag),
    size: Number.isSafeInteger(size) && size >= 0 ? size : null,
    updatedAt: normTime(object.updatedAt ?? object.updated_at),
  };
}

/** One manifest entry: {key, bucket, name, etag, size, updatedAt, contentHash, mimetype}. */
export function manifestEntry(object, hash) {
  if (!object?.bucket || !object?.name) fail('warm_object_path_required');
  if (!HASH.test(hash || '')) fail('warm_content_hash_required');
  return { key: warmKey(object), bucket: object.bucket, name: object.name, ...objectIdentity(object),
    contentHash: hash, mimetype: object.mimetype || null };
}

export function emptyManifest() {
  return { kind: WARM_MANIFEST_KIND, version: WARM_MANIFEST_VERSION, objects: {} };
}

function checkManifest(manifest) {
  if (!manifest) return emptyManifest();
  if (manifest.kind !== WARM_MANIFEST_KIND || manifest.version !== WARM_MANIFEST_VERSION || typeof manifest.objects !== 'object') {
    fail('warm_manifest_invalid');
  }
  return manifest;
}

/**
 * Unchanged only when we can prove it: same size, and the etag and/or
 * updated_at are present on both sides and equal. A listing that carries
 * neither etag nor updated_at is always pulled again (never trust size alone).
 */
export function sameObject(recorded, listed) {
  const a = objectIdentity(recorded), b = objectIdentity(listed);
  if (a.size === null || a.size !== b.size) return false;
  let proven = false;
  for (const field of ['etag', 'updatedAt']) {
    if (a[field] === null || b[field] === null) continue;
    if (a[field] !== b[field]) return false;
    proven = true;
  }
  return proven;
}

/** Diff a fresh source listing against the warm manifest. Arrays sorted by key. */
export function diffManifest(manifest, listing) {
  const warm = checkManifest(manifest).objects;
  const added = [], changed = [], unchanged = [];
  const seen = new Set();
  for (const object of listing) {
    const key = warmKey(object);
    if (seen.has(key)) fail('warm_duplicate_object');
    seen.add(key);
    const recorded = warm[key];
    if (!recorded) added.push(object);
    else if (sameObject(recorded, object)) unchanged.push(recorded);
    else changed.push(object);
  }
  const deleted = Object.values(warm).filter(entry => !seen.has(entry.key));
  const byKey = (a, b) => (warmKey(a) < warmKey(b) ? -1 : warmKey(a) > warmKey(b) ? 1 : 0);
  return { added: added.sort(byKey), changed: changed.sort(byKey), deleted: deleted.sort(byKey), unchanged: unchanged.sort(byKey) };
}

/**
 * Merge: unchanged warm entries + freshly pulled entries (newer replaces
 * older); deleted objects drop out. `pulled` are manifest entries for every
 * added/changed object. Throws if anything the diff asked for is missing.
 */
export function mergeManifest(diff, pulled) {
  const fresh = new Map(pulled.map(entry => [entry.key, entry]));
  const merged = emptyManifest();
  for (const entry of diff.unchanged) merged.objects[entry.key] = entry;
  for (const object of [...diff.added, ...diff.changed]) {
    const entry = fresh.get(warmKey(object));
    if (!entry) fail('warm_pull_missing');
    merged.objects[entry.key] = entry;
  }
  return merged;
}

/** Every listed object is in the manifest, nothing extra, and its bytes are in the store. */
export async function assertComplete({ manifest, listing, store }) {
  const keys = new Set(listing.map(warmKey));
  const entries = Object.values(manifest.objects);
  if (entries.length !== keys.size || entries.some(entry => !keys.has(entry.key))) fail('warm_set_incomplete');
  for (const entry of entries) if (!await store.hasObject(entry.contentHash)) fail('warm_object_missing');
  return true;
}

/**
 * One warm escape over `listing` (included objects from the source).
 * `pull(object)` downloads one object from the source and returns its bytes.
 * Returns the complete merged manifest plus counts; the warm manifest in the
 * store is replaced only after every pull succeeded and the set is complete.
 */
export async function warmEscape({ store, listing, pull }) {
  const previous = checkManifest(await store.getManifest());
  const diff = diffManifest(previous, listing);
  const pulled = [];
  for (const object of [...diff.added, ...diff.changed]) {
    const bytes = await pull(object);
    if (!Buffer.isBuffer(bytes)) fail('warm_pull_not_bytes');
    const hash = contentHash(bytes);
    if (!await store.hasObject(hash)) await store.putObject(hash, bytes);
    pulled.push(manifestEntry({ ...object, size: object.size ?? bytes.length }, hash));
  }
  const manifest = mergeManifest(diff, pulled);
  await assertComplete({ manifest, listing, store });
  await store.putManifest(manifest);
  // Garbage-collect bytes no longer referenced (deleted or replaced objects).
  const live = new Set(Object.values(manifest.objects).map(entry => entry.contentHash));
  const stale = new Set(Object.values(previous.objects).map(entry => entry.contentHash).filter(hash => !live.has(hash)));
  for (const hash of stale) await store.deleteObject(hash);
  return {
    manifest,
    counts: { added: diff.added.length, changed: diff.changed.length, deleted: diff.deleted.length, unchanged: diff.unchanged.length },
    pulledBytes: pulled.reduce((sum, entry) => sum + (entry.size || 0), 0),
  };
}

/** Yield every object of a (complete) manifest with its verified bytes, for writing into a capsule. */
export async function* materialize({ store, manifest }) {
  for (const entry of Object.values(manifest.objects).sort((a, b) => (a.key < b.key ? -1 : 1))) {
    const bytes = await store.getObject(entry.contentHash);
    if (contentHash(bytes) !== entry.contentHash) fail('warm_object_corrupt');
    yield { entry, bytes };
  }
}

/** TESTS ONLY: warm store backed by a local directory. Never point this at a workstation drive in production. */
export function createLocalDirWarmStore(dir) {
  if (!dir) fail('warm_dir_required');
  const objectPath = hash => {
    if (!HASH.test(hash || '')) fail('warm_content_hash_required');
    return join(dir, 'objects', hash);
  };
  const manifestPath = join(dir, 'manifest.json');
  return Object.freeze({
    async getManifest() {
      try { return JSON.parse(await readFile(manifestPath, 'utf8')); } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
      }
    },
    async putManifest(manifest) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      const tmp = `${manifestPath}.tmp`;
      await writeFile(tmp, `${JSON.stringify(manifest)}\n`, { mode: 0o600 });
      await rename(tmp, manifestPath);
    },
    async hasObject(hash) {
      try { await stat(objectPath(hash)); return true; } catch { return false; }
    },
    getObject: async hash => readFile(objectPath(hash)),
    async putObject(hash, bytes) {
      if (contentHash(bytes) !== hash) fail('warm_content_hash_mismatch');
      await mkdir(join(dir, 'objects'), { recursive: true, mode: 0o700 });
      await writeFile(objectPath(hash), bytes, { mode: 0o600 });
    },
    deleteObject: async hash => rm(objectPath(hash), { force: true }),
  });
}
