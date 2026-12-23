/**
 * Project sizes for a signed-in (OAuth) Supabase connection, for the cockpit (docs/COCKPIT-SPEC.md 2a).
 * Uses the SAME fixed query as the customer-side helper (cloud/helper/pb-inventory), on Supabase's read-only route,
 * so a PAT connection and a sign-in connection measure a project identically.
 */
import { REF_RE, SIZE_SQL } from '../../cloud/helper/pb-inventory/handler.mjs';
import { runReadOnly } from './copy-inventory.mjs';

export const MAX_SIZE_REFS = 60;

const MANAGED = `'pg_catalog','information_schema','pg_toast','auth','storage','realtime','_realtime','extensions','graphql','graphql_public','vault','pgsodium','pgsodium_masks','supabase_functions','supabase_migrations','net','cron','pgbouncer','_analytics','pgtle','topology','tiger','tiger_data','pgmq'`;

export const PROJECT_SIZE_SQL = `${SIZE_SQL},
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p') AND NOT c.relispartition
      AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
      AND n.nspname NOT IN (${MANAGED}))::bigint AS user_tables,
  GREATEST(
    (SELECT max(GREATEST(last_sign_in_at, updated_at, created_at)) FROM auth.users),
    (SELECT max(created_at) FROM auth.audit_log_entries),
    (SELECT max(GREATEST(updated_at, created_at)) FROM storage.objects)
  ) AS last_active`;

const num = v => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : null; };
const iso = v => (typeof v === 'string' && v.trim() ? v : null);

/** Valid, unique refs from a request body, or null when the list is unusable. */
export function sizeRefsFrom(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_SIZE_REFS) return null;
  if (!raw.every(r => typeof r === 'string' && REF_RE.test(r))) return null;
  return [...new Set(raw)];
}

function errorWord(status) {
  if (status === 401) return 'token_rejected';
  if (status === 403) return 'no_access';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  return 'supabase_error';
}

const API = 'https://api.supabase.com/v1';
const DISK_TIMEOUT_MS = 3500;

async function getDiskJson(fetchImpl, url, token) {
  try {
    const res = await fetchImpl(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(DISK_TIMEOUT_MS),
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/** Optional disk free space & auto-growth config for a project (never fails the row if unreadable). */
export async function fetchProjectDisk({ token, ref, fetchImpl = fetch }) {
  if (!token || !REF_RE.test(String(ref || ''))) return null;
  const base = `${API}/projects/${ref}/config/disk`;
  const [disk, util, autoscale] = await Promise.all([
    getDiskJson(fetchImpl, base, token),
    getDiskJson(fetchImpl, `${base}/util`, token),
    getDiskJson(fetchImpl, `${base}/autoscale`, token),
  ]);
  const m = util?.metrics || {};
  return {
    diskSizeGb: num(disk?.attributes?.size_gb),
    diskTotalBytes: num(m.fs_size_bytes),
    diskAvailBytes: num(m.fs_avail_bytes),
    autoscaleGrowthPercent: autoscale && typeof autoscale === 'object' ? num(autoscale.growth_percent) : null,
    autoscaleMaxSizeGb: autoscale && typeof autoscale === 'object' ? num(autoscale.max_size_gb) : null,
  };
}

/** One project's size & activity: { ok: true, size } or { ok: false, error } (a fixed word, never Supabase's text). */
export async function sizeProject({ token, ref, run = runReadOnly, fetchDisk = run === runReadOnly ? fetchProjectDisk : null }) {
  try {
    const [rows, disk] = await Promise.all([
      run({ token, projectRef: ref, query: PROJECT_SIZE_SQL }),
      fetchDisk ? fetchDisk({ token, ref }).catch(() => null) : Promise.resolve(null),
    ]);
    const r = Array.isArray(rows) ? rows[0] : null;
    const core = { dbBytes: num(r?.db_bytes), logBytes: num(r?.log_bytes), storageBytes: num(r?.storage_bytes), storageFiles: num(r?.storage_files) };
    if (Object.values(core).some(v => v === null)) return { ok: false, error: 'size_unreadable' };
    return {
      ok: true,
      size: {
        ...core,
        userTables: num(r?.user_tables),
        lastActive: iso(r?.last_active),
        ...(disk ? {
          diskSizeGb: disk.diskSizeGb,
          diskTotalBytes: disk.diskTotalBytes,
          diskAvailBytes: disk.diskAvailBytes,
          autoscaleGrowthPercent: disk.autoscaleGrowthPercent,
          autoscaleMaxSizeGb: disk.autoscaleMaxSizeGb,
        } : {}),
      },
    };
  } catch (error) {
    return { ok: false, error: error?.status ? errorWord(error.status) : 'supabase_unreachable' };
  }
}

/** Sizes for many refs, a few at a time: { [ref]: result }. */
export async function sizeProjects({ token, refs, size = sizeProject, concurrency = 6 }) {
  const out = {};
  const queue = [...refs];
  const worker = async () => {
    while (queue.length) {
      const ref = queue.shift();
      out[ref] = await size({ token, ref });
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
  return out;
}
