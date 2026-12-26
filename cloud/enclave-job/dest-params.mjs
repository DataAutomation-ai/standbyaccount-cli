/**
 * Destination empty validation & Postgres parameter preflight / auto-tuning
 * (owner directive 2026-12-23).
 *
 * When a runner is created against a blank destination (or approved replace),
 * large single-transaction restores (`psql --single-transaction`) can fail on
 * Supabase default Postgres limits — especially `max_locks_per_transaction`
 * (default 64 -> `ERROR: out of shared memory`), `statement_timeout`, and
 * `maintenance_work_mem`.
 *
 * This module:
 *  1. Reads destination Postgres parameters and source lockable object counts.
 *  2. Computes required cluster-level (`max_locks_per_transaction`) and
 *     session-level (`statement_timeout`, `lock_timeout`,
 *     `idle_in_transaction_session_timeout`, `maintenance_work_mem`) tuning.
 *  3. Applies required cluster parameters on the verified-empty destination via
 *     Supabase Management API `PATCH /v1/projects/{ref}/config/database/postgres`,
 *     waiting cleanly for Postgres to answer again if a restart occurs.
 *  4. Emits fixed, zero-knowledge adjustment metadata so the UI and run receipt
 *     inform the customer clearly that the changes were required.
 */

import { destinationBlocks, UNVERIFIED_DESTINATION_BLOCKS } from '../../netlify/shared/destination-capacity.mjs';

const SUPABASE_API = 'https://api.supabase.com';
const REF_RE = /^[a-z0-9]{20}$/;
const PARAM_NAME_RE = /^[a-z_]{3,48}$/;
const PARAM_VAL_RE = /^[A-Za-z0-9_. -]{1,32}$/;

/** Read-only query on destination: current transaction-memory & timeout parameters. */
export const DEST_PARAMS_SQL = `SELECT json_build_object(
  'max_locks_per_transaction', current_setting('max_locks_per_transaction', true),
  'statement_timeout', current_setting('statement_timeout', true),
  'lock_timeout', current_setting('lock_timeout', true),
  'maintenance_work_mem', current_setting('maintenance_work_mem', true),
  'work_mem', current_setting('work_mem', true),
  'shared_buffers', current_setting('shared_buffers', true)
)::text`;

/** Read-only query on source: count of non-system relations/indexes/sequences/views that acquire locks during a single-transaction restore. */
export const SOURCE_OBJECT_COUNT_SQL = `SELECT count(*)::int::text FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND c.relkind IN ('r', 'p', 'i', 'I', 'S', 'v', 'm', 'f')`;

/** Read-only query on source: total Storage file bytes across storage.objects (metadata->>'size'). */
export const SOURCE_STORAGE_BYTES_SQL = `SELECT COALESCE(SUM(CASE WHEN (metadata->>'size') ~ '^[0-9]+$' THEN (metadata->>'size')::bigint ELSE 0 END), 0)::text FROM storage.objects`;

const parseIntSafe = value => {
  const n = Number.parseInt(String(value ?? '').trim(), 10);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
};

/** Parse memory setting like '64MB', '128MB', '1GB', '65536kB' into MiB. */
export function parsePgMemoryMiB(raw) {
  const text = String(raw ?? '').trim();
  const m = /^(\d+(?:\.\d+)?)\s*(kB|MB|GB|TB|B)?$/i.exec(text);
  if (!m) return null;
  const val = Number(m[1]);
  const unit = (m[2] || 'kB').toLowerCase();
  if (unit === 'b') return val / (1024 * 1024);
  if (unit === 'kb') return val / 1024;
  if (unit === 'mb') return val;
  if (unit === 'gb') return val * 1024;
  if (unit === 'tb') return val * 1024 * 1024;
  return null;
}

/** Required `max_locks_per_transaction` for a single-transaction restore of `sourceObjectCount` lockable objects. */
export function requiredLocksForObjects(sourceObjectCount) {
  const count = Number.isSafeInteger(sourceObjectCount) && sourceObjectCount > 0 ? sourceObjectCount : 0;
  if (count < 30) return 64;
  // ~2.5x headroom over object count (tables + indexes + constraints + triggers), rounded up to 64, min 256, max 1024.
  const needed = Math.ceil((count * 2.5) / 64) * 64;
  return Math.max(256, Math.min(1024, needed));
}

export function parseDestParams(raw) {
  let obj;
  try { obj = typeof raw === 'string' ? JSON.parse(raw.trim()) : raw; } catch { return null; }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  return {
    max_locks_per_transaction: parseIntSafe(obj.max_locks_per_transaction),
    statement_timeout: typeof obj.statement_timeout === 'string' ? obj.statement_timeout.trim() : null,
    lock_timeout: typeof obj.lock_timeout === 'string' ? obj.lock_timeout.trim() : null,
    maintenance_work_mem: typeof obj.maintenance_work_mem === 'string' ? obj.maintenance_work_mem.trim() : null,
    work_mem: typeof obj.work_mem === 'string' ? obj.work_mem.trim() : null,
    shared_buffers: typeof obj.shared_buffers === 'string' ? obj.shared_buffers.trim() : null,
  };
}

/**
 * Evaluate which Postgres parameters must be tuned before restoring into the destination.
 * Returns { ok, clusterPatch, sessionSql, adjustments, notice }.
 */
export function evaluateDestParams({ sourceObjectCount = 0, current = null } = {}) {
  const parsed = parseDestParams(current) || {};
  const adjustments = [];
  const clusterPatch = {};

  const requiredLocks = requiredLocksForObjects(sourceObjectCount);
  const currentLocks = parsed.max_locks_per_transaction;
  if (currentLocks !== null && currentLocks < requiredLocks) {
    clusterPatch.max_locks_per_transaction = requiredLocks;
    adjustments.push({
      param: 'max_locks_per_transaction',
      before: String(currentLocks),
      after: String(requiredLocks),
      scope: 'cluster',
      required: true,
      reason: 'prevents out-of-shared-memory errors during large single-transaction restores',
    });
  }

  // Session-level parameters applied safely on the restore connection only
  const sessionSql = [
    "SET statement_timeout = '0';",
    "SET lock_timeout = '0';",
    "SET idle_in_transaction_session_timeout = '0';",
  ];
  if (parsed.statement_timeout && parsed.statement_timeout !== '0') {
    adjustments.push({
      param: 'statement_timeout',
      before: parsed.statement_timeout,
      after: '0 (restore session)',
      scope: 'session',
      required: true,
      reason: 'prevents timeout mid-restore on large schemas or indexes',
    });
  }
  const currentMaintMiB = parsePgMemoryMiB(parsed.maintenance_work_mem);
  const sharedMiB = parsePgMemoryMiB(parsed.shared_buffers);
  // Safe cap: target 128MB if shared_buffers >= 256MB, else 64MB if below 64MB
  const targetMaintMiB = sharedMiB !== null && sharedMiB < 256 ? 64 : 128;
  if (currentMaintMiB !== null && currentMaintMiB < targetMaintMiB) {
    sessionSql.push(`SET maintenance_work_mem = '${targetMaintMiB}MB';`);
    adjustments.push({
      param: 'maintenance_work_mem',
      before: parsed.maintenance_work_mem,
      after: `${targetMaintMiB}MB (restore session)`,
      scope: 'session',
      required: true,
      reason: 'accelerates index creation and foreign-key checks during restore',
    });
  }

  const notice = adjustments.length
    ? `Required destination Postgres parameters adjusted: ${adjustments.map(a => `${a.param} ${a.before} -> ${a.after}`).join('; ')}.`
    : 'Destination Postgres parameters already meet single-transaction restore requirements.';

  return {
    ok: true,
    needsClusterPatch: Object.keys(clusterPatch).length > 0,
    clusterPatch,
    sessionSql,
    adjustments,
    notice,
  };
}

/**
 * Apply required cluster-level Postgres parameter changes (e.g. `max_locks_per_transaction`)
 * on a verified-empty destination via Supabase Management API, then wait briefly if Postgres reloads.
 */
export async function applyDestClusterParams({
  targetRef,
  managementToken,
  clusterPatch,
  fetchImpl = globalThis.fetch,
  waitReady = null,
} = {}) {
  if (!clusterPatch || Object.keys(clusterPatch).length === 0) return { applied: false, reason: 'none_needed' };
  if (!REF_RE.test(String(targetRef || '')) || !managementToken) return { applied: false, reason: 'no_management_token' };
  let res;
  try {
    res = await fetchImpl(`${SUPABASE_API}/v1/projects/${targetRef}/config/database/postgres`, {
      method: 'PATCH',
      redirect: 'error',
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15_000) : undefined,
      headers: {
        Authorization: `Bearer ${managementToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(clusterPatch),
    });
  } catch {
    return { applied: false, reason: 'api_unreachable' };
  }
  if (!res.ok) return { applied: false, reason: `http_${res.status}`, http: res.status };
  if (typeof waitReady === 'function') {
    await waitReady().catch(() => {});
  }
  return { applied: true, patch: clusterPatch };
}

/**
 * Evaluate destination storage & database disk adequacy before copying a single byte
 * (owner directive 2026-12-23: pre-assess adequate storage, empty state, and Postgres params).
 */
export function evaluateDestCapacity({
  cap = null,
  dbBytes = null,
  storageBytes = 0,
  headroom = 1.25,
  scrubDestination = false,
} = {}) {
  const db = Number.isFinite(dbBytes) && dbBytes >= 0 ? dbBytes : null;
  const st = Number.isFinite(storageBytes) && storageBytes >= 0 ? storageBytes : 0;
  const mb = b => (Number.isFinite(b) && b >= 0 ? Math.round((b / 1e6) * 10) / 10 : null);
  const metrics = {
    sourceDbMb: mb(db),
    sourceStorageMb: mb(st),
    destFreeMb: mb(cap?.diskAvailBytes),
    destSizeMb: typeof cap?.diskSizeGb === 'number' && cap.diskSizeGb >= 0 ? Math.round(cap.diskSizeGb * 1000) : null,
    destPlan: typeof cap?.plan === 'string' && /^[a-z0-9_-]{2,20}$/i.test(cap.plan) ? cap.plan.toLowerCase() : null,
  };
  if (!cap || db === null) {
    return {
      ok: true,
      code: 'capacity_unverified',
      blocks: [],
      metrics,
      notice: `Destination capacity telemetry unavailable (source DB ${metrics.sourceDbMb ?? '?'} MB, Storage ${metrics.sourceStorageMb ?? 0} MB); continuing.`,
    };
  }
  const allBlocks = destinationBlocks(cap, { dbBytes: db, storageBytes: st }, { headroom, scrubDestination });
  const hardBlocks = allBlocks.filter(code => !UNVERIFIED_DESTINATION_BLOCKS.includes(code));
  if (hardBlocks.length) {
    const code = hardBlocks[0];
    return {
      ok: false,
      code,
      blocks: hardBlocks,
      metrics,
      notice: `Destination storage/disk insufficient (${code}): source DB ${metrics.sourceDbMb} MB + Storage ${metrics.sourceStorageMb} MB exceeds destination ${metrics.destPlan || 'unknown'} plan capacity (${metrics.destFreeMb ?? '?'} MB free).`,
    };
  }
  const unverified = allBlocks.some(code => UNVERIFIED_DESTINATION_BLOCKS.includes(code));
  return {
    ok: true,
    code: unverified ? 'capacity_unverified' : 'capacity_ok',
    blocks: [],
    metrics,
    notice: unverified
      ? `Destination plan (${metrics.destPlan || 'unknown'}) checked; disk telemetry unavailable (source DB ${metrics.sourceDbMb} MB, Storage ${metrics.sourceStorageMb} MB).`
      : `Destination storage & disk verified adequate: source DB ${metrics.sourceDbMb} MB + Storage ${metrics.sourceStorageMb} MB fits ${metrics.destPlan || 'destination'} plan (${metrics.destFreeMb ?? '?'} MB free).`,
  };
}

/** Zero-knowledge wire sanitizer for capacity metrics (fixed numbers & plan word only). */
export function sanitizeCapacityMetrics(m) {
  if (!m || typeof m !== 'object') return undefined;
  const num = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1e9 ? Math.round(v * 10) / 10 : null);
  const out = {};
  for (const k of ['sourceDbMb', 'sourceStorageMb', 'destFreeMb', 'destSizeMb']) {
    const v = num(m[k]);
    if (v !== null) out[k] = v;
  }
  if (typeof m.destPlan === 'string' && /^[a-z0-9_-]{2,20}$/i.test(m.destPlan)) out.destPlan = m.destPlan.toLowerCase();
  return Object.keys(out).length ? out : undefined;
}

/** Zero-knowledge wire sanitizer for early-test progress reporting. */
export function sanitizeParamAdjustments(adjustments) {
  if (!Array.isArray(adjustments) || !adjustments.length) return undefined;
  const out = adjustments.slice(0, 8)
    .filter(a => a && PARAM_NAME_RE.test(a.param || '') && PARAM_VAL_RE.test(a.before || '') && PARAM_VAL_RE.test(a.after || ''))
    .map(a => ({
      param: a.param,
      before: a.before,
      after: a.after,
      scope: a.scope === 'cluster' ? 'cluster' : 'session',
      required: a.required !== false,
    }));
  return out.length ? out : undefined;
}
