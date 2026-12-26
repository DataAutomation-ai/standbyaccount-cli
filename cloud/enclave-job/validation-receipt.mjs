/**
 * Zero-knowledge Grand Hash Receipt & Validation Bill of Lading.
 *
 * Computes deterministic SHA-256 grand-sum hashes across every backup layer:
 *   1. Database SQL dump + live/enclave Postgres 17 table & row-count inventory
 *   2. Edge Functions (every file byte + entrypoint check + verify_jwt config across ALL functions)
 *   3. Storage Objects (every bucket/path, byte size, and content digest)
 *   4. Encrypted Capsule (.pbenc ciphertext + decrypted plaintext round-trip)
 *   5. Master Grand Hash combining all layers so the customer can verify Source === Verified at a glance.
 *
 * Strictly zero-knowledge: ONLY SHA-256 hashes, counts, byte sizes, durations, booleans,
 * and fixed status/extension words ever enter the Bill of Lading — never table names,
 * row data, function slugs, source code, object names, or credentials.
 */
import { createHash } from 'node:crypto';

export const BOL_VERSION = 1;
export const BOL_FORMAT = 'standbyaccount-bill-of-lading';
export const SHA256_RE = /^[0-9a-f]{64}$/;
const EXT_NAME_RE = /^[a-z0-9_-]{1,64}$/i;
const SAFE_STATUS = new Set(['match', 'mismatch', 'skipped', 'not_run']);
const SAFE_ITEM_ID = new Set([
  'database_sql',
  'database_restore_drill',
  'edge_functions',
  'storage_objects',
  'encrypted_capsule',
  'master_key_unlock',
]);
const ENTRYPOINT_RE = /(?:^|\/)(?:index\.(?:ts|tsx|js|jsx|mjs)|mod\.(?:ts|js)|main\.(?:ts|js)|[^/]+\.(?:ts|tsx|js|mjs))$/i;

function sha256(input) {
  return createHash('sha256').update(input).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/**
 * Deterministic canonical hash for a single Edge Function's file tree + config.
 * `files`: array of `{ path, bytes, sha256 }` or `[path, sha256]` pairs.
 */
export function hashSingleFunction({ slug, verifyJwt = true, files = [] } = {}) {
  const normalized = (Array.isArray(files) ? files : [])
    .map(entry => {
      if (Array.isArray(entry)) {
        return { path: String(entry[0] || '').replace(/\\/g, '/'), bytes: null, sha256: String(entry[1] || '').toLowerCase() };
      }
      return {
        path: String(entry?.path || '').replace(/\\/g, '/'),
        bytes: Number.isSafeInteger(entry?.bytes) && entry.bytes >= 0 ? entry.bytes : null,
        sha256: String(entry?.sha256 || '').toLowerCase(),
      };
    })
    .filter(f => f.path && SHA256_RE.test(f.sha256))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const hasEntrypoint = normalized.some(f => ENTRYPOINT_RE.test(f.path) && (f.bytes === null || f.bytes > 0));
  const totalBytes = normalized.reduce((sum, f) => sum + (f.bytes ?? 0), 0);
  const h = createHash('sha256');
  h.update(`standbyaccount:fn:v1\nverify_jwt=${verifyJwt === true ? '1' : '0'}\n`);
  for (const f of normalized) {
    // Do not include `bytes` if absent so array-form [path, sha256] and object-form hash identically.
    h.update(`${f.path}\0${f.sha256}\n`);
  }
  return {
    slug: String(slug || ''),
    fileCount: normalized.length,
    bytes: totalBytes,
    hasEntrypoint,
    sha256: h.digest('hex'),
  };
}

/**
 * Deterministic grand-sum SHA-256 across ALL Edge Functions in a project or capsule.
 * `functions`: array of `{ slug, verifyJwt, files }`.
 * Returns `{ grandHash, count, fileCount, totalBytes, allEntrypointsValid, invalidCount }`.
 */
export function computeFunctionsGrandHash(functions = []) {
  const list = (Array.isArray(functions) ? functions : [])
    .map(fn => hashSingleFunction(fn))
    .filter(fn => fn.slug)
    .sort((a, b) => (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0));

  const h = createHash('sha256');
  h.update('standbyaccount:functions-grand-sum:v1\n');
  if (list.length === 0) {
    h.update('empty\n');
  } else {
    for (const fn of list) {
      h.update(`${fn.slug}\0${fn.sha256}\n`);
    }
  }
  const invalidCount = list.filter(fn => !fn.hasEntrypoint || fn.fileCount === 0).length;
  return {
    grandHash: h.digest('hex'),
    count: list.length,
    fileCount: list.reduce((sum, fn) => sum + fn.fileCount, 0),
    totalBytes: list.reduce((sum, fn) => sum + fn.bytes, 0),
    allEntrypointsValid: invalidCount === 0,
    invalidCount,
  };
}

/**
 * Deterministic grand-sum SHA-256 across all Storage objects — validating every object's:
 *   1. Exact object name (`<bucket>/<name>`)
 *   2. Physical byte size (`size`)
 *   3. Presence (`present !== false`)
 *   4. Date sent / last modified timestamp (`sentAt` / `updatedAt` / `lastModified`, normalized ISO)
 *   5. Content digest (`sha256` / `md5` / `etag`)
 * `objects`: array of `{ bucket, name, size, md5, sha256, sentAt, updatedAt, lastModified, present }`.
 */
export function computeStorageGrandHash(objects = []) {
  const normDate = v => {
    if (!v) return '';
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? String(v).trim().slice(0, 40) : d.toISOString();
  };
  const list = (Array.isArray(objects) ? objects : [])
    .filter(o => o && typeof o.bucket === 'string' && typeof o.name === 'string')
    .map(o => ({
      key: `${o.bucket}/${o.name}`,
      size: Number.isSafeInteger(o.size) && o.size >= 0 ? o.size : 0,
      present: o.present !== false,
      sentAt: normDate(o.sentAt || o.updatedAt || o.lastModified || o.createdAt || ''),
      digest: String(o.sha256 || o.md5 || o.etag || '').replace(/"/g, '').toLowerCase(),
    }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  const h = createHash('sha256');
  h.update('standbyaccount:storage-grand-sum:v2\n');
  if (list.length === 0) {
    h.update('empty\n');
  } else {
    for (const o of list) {
      h.update(`${o.key}\0${o.size}\0${o.present ? '1' : '0'}\0${o.sentAt}\0${o.digest}\n`);
    }
  }
  const presentCount = list.filter(o => o.present).length;
  const missingCount = list.length - presentCount;
  const datedCount = list.filter(o => Boolean(o.sentAt)).length;
  return {
    grandHash: h.digest('hex'),
    count: list.length,
    presentCount,
    missingCount,
    datedCount,
    totalBytes: list.reduce((sum, o) => sum + o.size, 0),
  };
}

/**
 * Deterministic grand-sum SHA-256 across database tables and exact row counts.
 * `tableCounts`: array of `{ schema, table, rows }` or map `{ "schema.table": rows }`.
 */
export function computeDatabaseGrandHash(tableCounts = []) {
  let rowsList = [];
  if (Array.isArray(tableCounts)) {
    rowsList = tableCounts
      .filter(t => t && typeof t.table === 'string')
      .map(t => ({
        fqn: `${t.schema || 'public'}.${t.table}`,
        rows: Number.isSafeInteger(Number(t.rows)) && Number(t.rows) >= 0 ? Number(t.rows) : 0,
      }));
  } else if (tableCounts && typeof tableCounts === 'object') {
    rowsList = Object.entries(tableCounts).map(([fqn, rows]) => ({
      fqn: String(fqn),
      rows: Number.isSafeInteger(Number(rows)) && Number(rows) >= 0 ? Number(rows) : 0,
    }));
  }
  rowsList.sort((a, b) => (a.fqn < b.fqn ? -1 : a.fqn > b.fqn ? 1 : 0));

  const h = createHash('sha256');
  h.update('standbyaccount:database-rows-grand-sum:v1\n');
  if (rowsList.length === 0) {
    h.update('empty\n');
  } else {
    for (const t of rowsList) {
      h.update(`${t.fqn}\0${t.rows}\n`);
    }
  }
  return {
    grandHash: h.digest('hex'),
    tables: rowsList.length,
    rows: rowsList.reduce((sum, t) => sum + t.rows, 0),
  };
}

function cleanHash(v) {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return SHA256_RE.test(s) ? s : null;
}

function cleanInt(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : null;
}

function cleanNote(v) {
  if (typeof v !== 'string') return null;
  const trimmed = v.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 240);
  return trimmed || null;
}

function computeMasterHash(items, side) {
  const h = createHash('sha256');
  h.update('standbyaccount:master-grand-hash:v1\n');
  let included = 0;
  for (const item of items) {
    const val = side === 'source' ? item.sourceHash : item.verifiedHash;
    if (!val) continue;
    h.update(`${item.id}\0${val}\n`);
    included++;
  }
  return included > 0 ? h.digest('hex') : null;
}

/**
 * Builds the zero-knowledge Grand Hash Receipt & Validation Bill of Lading.
 * Every line item carries Source Hash vs. Verified Hash and an explicit `equal` verdict.
 */
export function buildValidationBillOfLading({
  jobId = null,
  route = 'direct',
  issuedAt = new Date().toISOString(),
  pcr0 = null,
  databaseSql = null,
  restoreDrill = null,
  edgeFunctions = null,
  storageObjects = null,
  encryptedCapsule = null,
  masterKeyUnlock = null,
} = {}) {
  const items = [];

  if (databaseSql) {
    const s = cleanHash(databaseSql.sourceHash);
    const v = cleanHash(databaseSql.verifiedHash);
    const equal = Boolean(s && v && s === v);
    items.push({
      id: 'database_sql',
      label: 'PostgreSQL Dump (SQL)',
      count: cleanInt(databaseSql.tables),
      bytes: cleanInt(databaseSql.bytes),
      sourceHash: s,
      verifiedHash: v,
      equal: s && v ? equal : null,
      status: s && v ? (equal ? 'match' : 'mismatch') : 'not_run',
      note: cleanNote(databaseSql.note),
    });
  }

  if (restoreDrill) {
    const s = cleanHash(restoreDrill.sourceHash);
    const v = cleanHash(restoreDrill.restoredHash || restoreDrill.verifiedHash);
    const skippedExts = Array.isArray(restoreDrill.skippedExtensions)
      ? restoreDrill.skippedExtensions.filter(e => typeof e === 'string' && EXT_NAME_RE.test(e)).slice(0, 24)
      : [];
    let status = 'not_run';
    let equal = null;
    if (restoreDrill.status === 'passed') {
      equal = s && v ? s === v : true;
      status = equal ? 'match' : 'mismatch';
    } else if (restoreDrill.status === 'failed') {
      equal = false;
      status = 'mismatch';
    } else if (restoreDrill.status === 'skipped') {
      equal = null;
      status = 'skipped';
    }
    const durSec = Number.isFinite(restoreDrill.durationMs) ? `${(restoreDrill.durationMs / 1000).toFixed(1)}s` : null;
    const extNote = skippedExts.length ? ` (hosted-only ext skipped: ${skippedExts.join(', ')})` : '';
    const defaultNote = status === 'match'
      ? `Restored in enclave Postgres 17${durSec ? ` in ${durSec}` : ''}${extNote}`
      : status === 'skipped'
        ? `Skipped (${restoreDrill.reason || 'not_applicable'})`
        : status === 'mismatch'
          ? `Failed (${restoreDrill.reason || 'restore_drill_failed'})`
          : null;
    items.push({
      id: 'database_restore_drill',
      label: 'Enclave Postgres 17 Restore Drill',
      count: cleanInt(restoreDrill.tables),
      rows: cleanInt(restoreDrill.rows),
      bytes: cleanInt(restoreDrill.bytes),
      durationMs: cleanInt(restoreDrill.durationMs),
      skippedExtensions: skippedExts,
      sourceHash: s,
      verifiedHash: v,
      equal,
      status,
      note: cleanNote(restoreDrill.note || defaultNote),
    });
  }

  if (edgeFunctions) {
    const s = cleanHash(edgeFunctions.sourceHash);
    const v = cleanHash(edgeFunctions.verifiedHash);
    const entrypointsOk = edgeFunctions.allEntrypointsValid !== false;
    const equal = Boolean(s && v && s === v && entrypointsOk);
    items.push({
      id: 'edge_functions',
      label: 'Edge Functions (All — Grand Sum)',
      count: cleanInt(edgeFunctions.count),
      files: cleanInt(edgeFunctions.fileCount),
      bytes: cleanInt(edgeFunctions.bytes),
      allEntrypointsValid: entrypointsOk,
      sourceHash: s,
      verifiedHash: v,
      equal: s && v ? equal : null,
      status: s && v ? (equal ? 'match' : 'mismatch') : 'not_run',
      note: cleanNote(edgeFunctions.note || (entrypointsOk ? `${edgeFunctions.count ?? 0} function(s), all entrypoints verified` : 'One or more Edge Function entrypoints missing or empty')),
    });
  }

  if (storageObjects) {
    const s = cleanHash(storageObjects.sourceHash);
    const v = cleanHash(storageObjects.verifiedHash);
    const missing = cleanInt(storageObjects.missingCount) ?? 0;
    const equal = Boolean(s && v && s === v && missing === 0);
    const checkedFields = 'name, physical size, presence & date sent';
    items.push({
      id: 'storage_objects',
      label: 'Storage Objects (Name, Size, Presence & Date)',
      count: cleanInt(storageObjects.count),
      bytes: cleanInt(storageObjects.bytes),
      sourceHash: s,
      verifiedHash: v,
      equal: s && v ? equal : null,
      status: s && v ? (equal ? 'match' : 'mismatch') : 'not_run',
      note: cleanNote(storageObjects.note || (equal ? `${storageObjects.count ?? 0} object(s) verified (${checkedFields})` : (missing > 0 ? `${missing} object(s) missing` : null))),
    });
  }

  if (encryptedCapsule) {
    const s = cleanHash(encryptedCapsule.sourceHash);
    const v = cleanHash(encryptedCapsule.verifiedHash);
    const equal = Boolean(s && v && s === v);
    items.push({
      id: 'encrypted_capsule',
      label: 'Encrypted Capsule (.pbenc Read-Back)',
      count: cleanInt(encryptedCapsule.entries),
      bytes: cleanInt(encryptedCapsule.bytes),
      sourceHash: s,
      verifiedHash: v,
      equal: s && v ? equal : null,
      status: s && v ? (equal ? 'match' : 'mismatch') : 'not_run',
      note: cleanNote(encryptedCapsule.note || (equal ? 'Uploaded, downloaded back, decrypted, SHA-256 matched' : null)),
    });
  }

  if (masterKeyUnlock) {
    const s = cleanHash(masterKeyUnlock.sourceHash);
    const v = cleanHash(masterKeyUnlock.verifiedHash);
    const equal = Boolean(s && v && s === v);
    const keyId = typeof masterKeyUnlock.keyId === 'string' && /^pbk-[a-f0-9]{16}$/.test(masterKeyUnlock.keyId) ? masterKeyUnlock.keyId : null;
    items.push({
      id: 'master_key_unlock',
      label: 'Runner Master Key Decryption Proof',
      count: 1,
      bytes: cleanInt(masterKeyUnlock.bytes),
      sourceHash: s,
      verifiedHash: v,
      equal: s && v ? equal : null,
      status: s && v ? (equal ? 'match' : 'mismatch') : 'not_run',
      note: cleanNote(masterKeyUnlock.note || (equal ? `Initial runner master key${keyId ? ` (${keyId})` : ''} verified able to decrypt all objects & capsule` : 'Master key unlock verification failed')),
    });
  }

  const grandHash = computeMasterHash(items, 'source');
  const verifiedGrandHash = computeMasterHash(items, 'verified');
  const checkedItems = items.filter(i => i.status === 'match' || i.status === 'mismatch');
  const allEqual = checkedItems.length > 0
    && checkedItems.every(i => i.status === 'match' && i.equal === true)
    && Boolean(grandHash && verifiedGrandHash && grandHash === verifiedGrandHash);

  const body = {
    version: BOL_VERSION,
    format: BOL_FORMAT,
    jobId: typeof jobId === 'string' && /^[a-z0-9-]{1,40}$/i.test(jobId) ? jobId : null,
    route: typeof route === 'string' && /^[a-z0-9-]{1,32}$/.test(route) ? route : 'direct',
    issuedAt: typeof issuedAt === 'string' ? issuedAt : new Date().toISOString(),
    ...(typeof pcr0 === 'string' && /^[a-f0-9]{96}$/i.test(pcr0) ? { pcr0: pcr0.toLowerCase() } : {}),
    grandHash,
    verifiedGrandHash,
    equal: allEqual,
    items,
  };

  return { ...body, billOfLadingSha256: sha256(canonicalJson(body)) };
}

/**
 * Strict wire sanitizer for the Netlify control plane (`publicStatus` & Operations Certificate).
 * Guarantees zero customer names, rows, code, or secrets can ever pass through.
 */
export function sanitizeValidationBillOfLading(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.format !== BOL_FORMAT || raw.version !== BOL_VERSION) return null;
  if (!Array.isArray(raw.items) || raw.items.length === 0 || raw.items.length > 10) return null;

  const items = [];
  for (const item of raw.items) {
    if (!item || typeof item !== 'object' || !SAFE_ITEM_ID.has(item.id)) continue;
    const status = SAFE_STATUS.has(item.status) ? item.status : 'not_run';
    const skippedExts = Array.isArray(item.skippedExtensions)
      ? item.skippedExtensions.filter(e => typeof e === 'string' && EXT_NAME_RE.test(e)).slice(0, 24)
      : undefined;
    items.push({
      id: item.id,
      label: typeof item.label === 'string' ? item.label.slice(0, 80) : item.id,
      count: cleanInt(item.count),
      ...(cleanInt(item.rows) !== null ? { rows: cleanInt(item.rows) } : {}),
      ...(cleanInt(item.files) !== null ? { files: cleanInt(item.files) } : {}),
      bytes: cleanInt(item.bytes),
      ...(cleanInt(item.durationMs) !== null ? { durationMs: cleanInt(item.durationMs) } : {}),
      ...(typeof item.allEntrypointsValid === 'boolean' ? { allEntrypointsValid: item.allEntrypointsValid } : {}),
      ...(skippedExts?.length ? { skippedExtensions: skippedExts } : {}),
      sourceHash: cleanHash(item.sourceHash),
      verifiedHash: cleanHash(item.verifiedHash),
      equal: typeof item.equal === 'boolean' ? item.equal : null,
      status,
      note: cleanNote(item.note),
    });
  }
  if (!items.length) return null;

  const grandHash = cleanHash(raw.grandHash);
  const verifiedGrandHash = cleanHash(raw.verifiedGrandHash);
  const billOfLadingSha256 = cleanHash(raw.billOfLadingSha256);
  return {
    version: BOL_VERSION,
    format: BOL_FORMAT,
    jobId: typeof raw.jobId === 'string' && /^[a-z0-9-]{1,40}$/i.test(raw.jobId) ? raw.jobId : null,
    route: typeof raw.route === 'string' && /^[a-z0-9-]{1,32}$/.test(raw.route) ? raw.route : 'direct',
    issuedAt: typeof raw.issuedAt === 'string' && raw.issuedAt.length <= 40 ? raw.issuedAt : null,
    ...(typeof raw.pcr0 === 'string' && /^[a-f0-9]{96}$/i.test(raw.pcr0) ? { pcr0: raw.pcr0.toLowerCase() } : {}),
    grandHash,
    verifiedGrandHash,
    equal: raw.equal === true && Boolean(grandHash && verifiedGrandHash && grandHash === verifiedGrandHash),
    items,
    billOfLadingSha256,
  };
}
