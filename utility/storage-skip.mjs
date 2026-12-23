/**
 * Portabase — "Skip unchanged files" (storage layer only).
 *
 * Tables and Edge Functions are always captured in full. Only storage-bucket
 * objects may be left out of a capsule, and only when they are byte-for-byte
 * the same object that a previous capsule already holds.
 *
 * The comparison is made against a small manifest that lives encrypted in the
 * customer's own vault, next to the capsules. It records, per storage object,
 * the identity (size, etag, last-modified) and the sha256 of the bytes, plus
 * the id of the capsule that actually holds those bytes. A capsule that skips
 * an object records the reference in its own storage manifest, so a restore can
 * re-assemble the complete object set from the capsules in the vault.
 *
 * This module is pure: no filesystem, no network, no crypto. The crypto and
 * the vault live in utility/capsule-crypto.mjs and utility/vault-store.mjs.
 *
 * @module storage-skip
 * @license MIT
 */

import { baselineObjectUnchanged } from './portabase-core.mjs';

/** Format id of the encrypted sidecar stored in the customer's vault. */
export const STORAGE_SKIP_FORMAT_VERSION = 1;

/** Document kind written into the sidecar, so a wrong file is rejected early. */
export const STORAGE_SKIP_KIND = 'portabase-storage-skip';

/**
 * The helper text shown next to the backup option. This string is part of the
 * product surface: the UI, the CLI help and the docs must show it verbatim.
 */
export const STORAGE_SKIP_HELPER_TEXT =
  "Tables and edge functions are always fully backed up. Files in storage are only sent when they're new or changed.";

/** Payload location written for an object whose bytes live in another capsule. */
export const STORAGE_SKIP_PAYLOAD_LOCATION = 'prior-capsule';

/**
 * Resolve the "Skip unchanged files" option.
 *
 * Precedence: an explicit CLI flag wins, then the config file, then ON.
 * The feature is on by default — unchanged storage objects are the bulk of a
 * typical backup and re-sending them is what burns the transfer allowance.
 *
 * A delta capture is the one exception: a delta capsule already carries its
 * own cross-capsule reference, and two reference mechanisms in one capsule
 * cannot be re-assembled reliably. The delta flow wins and the skip is off.
 *
 * @param {{ config?: object, args?: string[], delta?: boolean }} input
 * @returns {boolean} true when unchanged storage objects may be skipped
 */
export function resolveSkipUnchangedFiles({ config = {}, args = [], delta = false } = {}) {
  if (delta) return false;
  const list = Array.isArray(args) ? args : [];
  if (list.includes('--no-skip-unchanged-files')) return false;
  if (list.includes('--skip-unchanged-files')) return true;
  const configured = config?.storage?.skipUnchanged ?? config?.capture?.skipUnchanged;
  if (typeof configured === 'boolean') return configured;
  return true;
}

/**
 * Stable key for one storage object: bucket id plus the object path.
 * Two different buckets may hold objects with the same name.
 * @param {string} bucketId
 * @param {string} name
 * @returns {string}
 */
export function storageObjectKey(bucketId, name) {
  return `${bucketId}/${name}`;
}

/**
 * Identity of a storage object, as recorded in the sidecar and compared
 * against the live listing.
 * @param {object} object - a storage-manifest object entry
 * @returns {{ size: number|null, etag: string|null, updatedAt: string|null, sha256: string|null }}
 */
export function storageObjectIdentity(object = {}) {
  return {
    size: Number.isSafeInteger(object?.size) ? object.size : null,
    etag: object?.etag || null,
    updatedAt: object?.updatedAt || null,
    sha256: object?.sha256 || null,
  };
}

/**
 * The single decision point: may this listed object be skipped?
 *
 * Returns the baseline entry when the object is provably unchanged, otherwise
 * null. The caller must transfer the object in full when null is returned.
 *
 * @param {Map<string, object>|null} baseline - key -> identity + holding capsule
 * @param {string} key - bucket id + object name
 * @param {object} identity - the live listing identity
 * @returns {object|null} the baseline entry when the object may be skipped
 */
export function shouldSkipObject(baseline, key, identity) {
  const entry = baseline?.get ? baseline.get(key) : null;
  if (!entry || !entry.capsuleId) return null;
  if (!baselineObjectUnchanged(entry, identity)) return null;
  return entry;
}

/**
 * Decide which listed objects may be skipped because a previous capsule
 * already holds the very same bytes.
 *
 * The rule is deliberately conservative: an object is only skipped when the
 * sidecar proves the size AND the tag (etag, else last-modified) match. A
 * missing sidecar entry, a missing sha256 or a missing tag means the object is
 * transferred in full — we never guess that a file is unchanged.
 *
 * @param {{ priorManifest?: object|null, listed?: Array<{ bucketId: string, name: string, size?: number, etag?: string, updatedAt?: string }> }} input
 * @returns {{ skipped: Map<string, object>, transferred: Array<object> }}
 */
export function planStorageTransfer({ priorManifest = null, listed = [] } = {}) {
  const prior = priorManifest?.objects && typeof priorManifest.objects === 'object' ? priorManifest.objects : {};
  const baseline = new Map();
  for (const [key, entry] of Object.entries(prior)) {
    if (!entry?.capsuleId) continue;
    baseline.set(key, {
      size: Number.isSafeInteger(entry.size) ? entry.size : null,
      etag: entry.etag || null,
      updatedAt: entry.updatedAt || null,
      sha256: entry.sha256 || null,
      capsuleId: entry.capsuleId,
    });
  }
  const skipped = new Map();
  const transferred = [];
  for (const item of Array.isArray(listed) ? listed : []) {
    const key = storageObjectKey(item.bucketId, item.name);
    const hit = shouldSkipObject(baseline, key, item);
    if (hit) {
      skipped.set(key, {
        key,
        bucketId: item.bucketId,
        name: item.name,
        size: hit.size,
        etag: hit.etag || null,
        updatedAt: hit.updatedAt || null,
        sha256: hit.sha256,
        capsuleId: hit.capsuleId,
      });
      continue;
    }
    transferred.push(item);
  }
  return { skipped, transferred };
}

/**
 * The creation time encoded in a capsule id, when it can be read.
 *
 * Capsule names are `<projectRef>-<ISO timestamp>` with the colons replaced by
 * dashes, so the age of a holder capsule is known without asking the vault.
 * This is what lets a capture notice that a holder is about to fall outside the
 * vault's retention window and re-send the object instead of pointing at a
 * capsule that will be deleted.
 *
 * @param {string} capsuleId
 * @returns {Date|null} the creation time, or null when the id carries no timestamp
 */
export function capsuleCreatedAt(capsuleId) {
  const match = /(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})(?:\.(\d{3}))?Z$/.exec(String(capsuleId || ''));
  if (!match) return null;
  const [, date, hour, minute, second, millis] = match;
  const value = Date.parse(`${date}T${hour}:${minute}:${second}.${millis || '000'}Z`);
  return Number.isFinite(value) ? new Date(value) : null;
}

/**
 * Drop every baseline entry whose holder capsule is no longer usable.
 *
 * The sidecar says "capsule X holds these bytes". Capsule X can disappear: a
 * retention rule deletes it, the customer removes it by hand, or the vault was
 * replaced. A skip that trusts a missing holder produces a capsule that claims
 * to be complete while the bytes are nowhere — the restore then fails, or
 * worse, restores an incomplete storage layer.
 *
 * So the vault is listed once per capture run, and every holder is checked
 * against that listing before anything is skipped. An object whose holder is
 * gone is simply transferred again.
 *
 * A holder that is still there but older than the retention window is treated
 * the same way: the vault is expected to delete it soon, and a capsule must
 * not depend on bytes it may lose.
 *
 * @param {Map<string, object>} baseline - key -> identity + holding capsule
 * @param {{ existingCapsuleIds?: Set<string>|string[]|null, retentionDays?: number|null, now?: Date }} options
 * @returns {{ baseline: Map<string, object>, missingCapsuleIds: string[], expiredCapsuleIds: string[],
 *   resentKeys: string[], vaultUnknown: boolean }}
 */
export function filterBaselineByExistingCapsules(baseline, {
  existingCapsuleIds = null,
  retentionDays = null,
  now = new Date(),
} = {}) {
  const entries = baseline instanceof Map ? baseline : new Map(Object.entries(baseline || {}));
  const kept = new Map();
  const missingCapsuleIds = new Set();
  const expiredCapsuleIds = new Set();
  const resentKeys = [];
  // A null listing means the vault could not be listed at all. Guessing would
  // risk pointing at a capsule that is not there, so nothing may be skipped.
  if (existingCapsuleIds === null || existingCapsuleIds === undefined) {
    for (const key of entries.keys()) resentKeys.push(key);
    return { baseline: kept, missingCapsuleIds: [], expiredCapsuleIds: [], resentKeys, vaultUnknown: true };
  }
  const present = existingCapsuleIds instanceof Set ? existingCapsuleIds : new Set(existingCapsuleIds);
  const window = Number.isFinite(retentionDays) && retentionDays > 0 ? retentionDays * 86400000 : null;
  const nowMs = now instanceof Date ? now.getTime() : Date.now();
  for (const [key, entry] of entries) {
    const capsuleId = entry?.capsuleId;
    if (!capsuleId) {
      resentKeys.push(key);
      continue;
    }
    if (!present.has(capsuleId)) {
      missingCapsuleIds.add(capsuleId);
      resentKeys.push(key);
      continue;
    }
    if (window) {
      const created = capsuleCreatedAt(capsuleId);
      if (created && nowMs - created.getTime() > window) {
        expiredCapsuleIds.add(capsuleId);
        resentKeys.push(key);
        continue;
      }
    }
    kept.set(key, entry);
  }
  return {
    baseline: kept,
    missingCapsuleIds: [...missingCapsuleIds].sort(),
    expiredCapsuleIds: [...expiredCapsuleIds].sort(),
    resentKeys,
    vaultUnknown: false,
  };
}

/**
 * Build the sidecar document from a finished storage manifest.
 *
 * Objects that were skipped again keep pointing at the capsule that holds
 * their bytes — never at the capsule that only references them. That keeps the
 * reference chain short and, more importantly, keeps it correct: the newest
 * capsule does not hold those bytes.
 *
 * An object whose payload location is `baseline` lives in the delta baseline,
 * not in this capsule. This capsule cannot vouch for those bytes, so the
 * sidecar says nothing about them.
 *
 * @param {{ projectRef: string, capsuleId: string, createdAt?: string, storageManifest?: object }} input
 * @returns {object} the sidecar document (before encryption)
 */
export function buildSkipManifest({ projectRef, capsuleId, createdAt = null, storageManifest = null } = {}) {
  const objects = {};
  for (const bucket of storageManifest?.buckets || []) {
    for (const object of bucket.objects || []) {
      if (object.payloadLocation === 'not-captured') continue;
      if (object.payloadLocation === 'baseline') continue;
      const key = storageObjectKey(bucket.id, object.name);
      const identity = storageObjectIdentity(object);
      const holder = object.payloadLocation === STORAGE_SKIP_PAYLOAD_LOCATION
        ? object.reference?.capsuleId || null
        : capsuleId;
      if (!holder) continue;
      objects[key] = { ...identity, capsuleId: holder };
    }
  }
  return {
    formatVersion: STORAGE_SKIP_FORMAT_VERSION,
    kind: STORAGE_SKIP_KIND,
    projectRef: projectRef || null,
    capsuleId: capsuleId || null,
    createdAt: createdAt || null,
    objects,
  };
}

/**
 * Validate a decrypted sidecar document. A malformed sidecar is never fatal:
 * the caller treats it as "no prior manifest" and transfers everything.
 * @param {object} document
 * @returns {object|null} the sidecar, or null when it is not usable
 */
export function parseSkipManifest(document) {
  if (!document || typeof document !== 'object') return null;
  if (document.kind !== STORAGE_SKIP_KIND) return null;
  if (document.formatVersion !== STORAGE_SKIP_FORMAT_VERSION) return null;
  if (!document.objects || typeof document.objects !== 'object') return null;
  return document;
}

/**
 * Objects of a capsule whose bytes are not in that capsule.
 *
 * These are the objects a restore has to fetch from another capsule in the
 * same vault before it can be complete.
 *
 * @param {object} storageManifest
 * @returns {Array<{ bucketId: string, name: string, size: number|null, sha256: string|null, capsuleId: string }>}
 */
export function collectReferencedObjects(storageManifest) {
  const referenced = [];
  for (const bucket of storageManifest?.buckets || []) {
    for (const object of bucket.objects || []) {
      if (object.payloadLocation !== STORAGE_SKIP_PAYLOAD_LOCATION) continue;
      const capsuleId = object.reference?.capsuleId;
      if (!capsuleId) continue;
      referenced.push({
        bucketId: bucket.id,
        name: object.name,
        size: Number.isSafeInteger(object.size) ? object.size : null,
        sha256: object.sha256 || null,
        capsuleId,
      });
    }
  }
  return referenced;
}

/**
 * Group the referenced objects by the capsule that holds their bytes.
 * @param {Array<object>} referenced
 * @returns {Map<string, Array<object>>}
 */
export function groupReferencesByCapsule(referenced = []) {
  const groups = new Map();
  for (const item of referenced) {
    if (!item?.capsuleId) continue;
    const list = groups.get(item.capsuleId) || [];
    list.push(item);
    groups.set(item.capsuleId, list);
  }
  return groups;
}

/**
 * The reference summary written into the inner manifest and the outer
 * capsule.json. It lets a tool find the capsules a restore depends on without
 * decrypting anything, and it lets `prune` protect them.
 *
 * @param {object} storageManifest
 * @returns {{ formatVersion: number, capsuleIds: string[], objectCount: number, totalBytes: number }}
 */
export function buildStorageReferenceIndex(storageManifest) {
  const referenced = collectReferencedObjects(storageManifest);
  const capsuleIds = [...new Set(referenced.map(item => item.capsuleId))].sort();
  return {
    formatVersion: STORAGE_SKIP_FORMAT_VERSION,
    capsuleIds,
    objectCount: referenced.length,
    totalBytes: referenced.reduce((total, item) => total + (Number(item.size) || 0), 0),
  };
}
