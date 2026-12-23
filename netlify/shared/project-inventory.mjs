/**
 * Read-only project inventory and per-bucket Storage file listing for the OAuth object browser & excluder.
 * Uses Supabase's read-only query route (`runReadOnly`) with the lookup slot's short-lived read-only OAuth token.
 * Strict validation on project ref and bucket id; never returns table rows or file contents.
 */
import { REF_RE } from '../../cloud/helper/pb-inventory/handler.mjs';
import { runReadOnly } from './copy-inventory.mjs';

const BUCKET_RE = /^[^\s/\\'"\u0000-\u001f]{1,100}$/;
const MANAGED = `'pg_catalog','information_schema','pg_toast','auth','storage','realtime','_realtime','extensions','graphql','graphql_public','vault','pgsodium','pgsodium_masks','supabase_functions','supabase_migrations','net','cron','pgbouncer','_analytics','pgtle','topology','tiger','tiger_data','pgmq'`;

export const BROWSER_INVENTORY_SQL = `SELECT json_build_object(
  'tables', COALESCE((
    SELECT json_agg(t ORDER BY t.bytes DESC, t.schema, t.name) FROM (
      SELECT n.nspname AS schema,
             c.relname AS name,
             GREATEST(c.reltuples::bigint, 0) AS rows,
             pg_total_relation_size(c.oid)::bigint AS bytes,
             GREATEST(
               (to_jsonb(st)->>'last_seq_scan')::timestamptz,
               (to_jsonb(st)->>'last_idx_scan')::timestamptz,
               st.last_vacuum, st.last_autovacuum, st.last_analyze, st.last_autoanalyze
             ) AS "lastUsed"
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      LEFT JOIN pg_stat_user_tables st ON st.relid = c.oid
      WHERE c.relkind IN ('r', 'p')
        AND n.nspname NOT IN (${MANAGED})
        AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
    ) t
  ), '[]'::json),
  'buckets', COALESCE((
    SELECT json_agg(b ORDER BY b.bytes DESC, b.name) FROM (
      SELECT bk.id AS name,
             count(o.id)::bigint AS files,
             COALESCE(sum(CASE WHEN (o.metadata->>'size') ~ '^[0-9]+$' THEN (o.metadata->>'size')::bigint ELSE 0 END), 0)::bigint AS bytes,
             bk.created_at AS "createdAt",
             GREATEST(bk.updated_at, max(o.updated_at), max(o.last_accessed_at)) AS "updatedAt"
      FROM storage.buckets bk
      LEFT JOIN storage.objects o ON o.bucket_id = bk.id
      GROUP BY bk.id, bk.created_at, bk.updated_at
    ) b
  ), '[]'::json),
  'logs', json_build_object(
    'signInHistory', CASE WHEN to_regclass('auth.audit_log_entries') IS NOT NULL THEN json_build_object(
      'rows', GREATEST((SELECT reltuples::bigint FROM pg_class WHERE oid = to_regclass('auth.audit_log_entries')), 0),
      'bytes', pg_total_relation_size(to_regclass('auth.audit_log_entries'))::bigint
    ) ELSE json_build_object('rows', 0, 'bytes', 0) END,
    'queueArchives', json_build_object(
      'tables', COALESCE((SELECT count(*)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'pgmq' AND c.relname LIKE 'a\\_%' ESCAPE '\\'), 0),
      'bytes', COALESCE((SELECT sum(pg_total_relation_size(c.oid))::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'pgmq' AND c.relname LIKE 'a\\_%' ESCAPE '\\'), 0)
    )
  )
) AS inventory`;

export function bucketRefFrom(raw) {
  return typeof raw === 'string' && BUCKET_RE.test(raw) ? raw : null;
}

export function buildBucketFilesSql(bucket, limit = 250) {
  const safeBucket = bucketRefFrom(bucket);
  if (!safeBucket) throw Object.assign(new Error('bad_bucket'), { code: 'bad_bucket' });
  const cap = Math.max(1, Math.min(500, Number.isInteger(limit) ? limit : 250));
  return `SELECT json_build_object(
    'total', (SELECT count(*)::bigint FROM storage.objects WHERE bucket_id = '${safeBucket}'),
    'files', COALESCE((
      SELECT json_agg(f) FROM (
        SELECT name,
               CASE WHEN (metadata->>'size') ~ '^[0-9]+$' THEN (metadata->>'size')::bigint ELSE 0 END AS bytes,
               created_at AS "createdAt",
               updated_at AS "updatedAt",
               last_accessed_at AS "lastAccessedAt"
        FROM storage.objects
        WHERE bucket_id = '${safeBucket}'
        ORDER BY bytes DESC, name ASC
        LIMIT ${cap}
      ) f
    ), '[]'::json)
  ) AS payload`;
}

const num = v => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? Math.round(n) : 0; };
const iso = v => (typeof v === 'string' && v.trim() ? v : null);

function errorWord(status) {
  if (status === 401) return 'token_rejected';
  if (status === 403) return 'no_access';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  return 'supabase_error';
}

export async function fetchProjectInventory({ token, ref, run = runReadOnly }) {
  if (typeof ref !== 'string' || !REF_RE.test(ref)) return { ok: false, error: 'bad_ref' };
  try {
    const rows = await run({ token, projectRef: ref, query: BROWSER_INVENTORY_SQL });
    const raw = Array.isArray(rows) ? rows[0]?.inventory : null;
    if (!raw || typeof raw !== 'object') return { ok: false, error: 'inventory_unreadable' };
    const tables = (Array.isArray(raw.tables) ? raw.tables : []).map(t => ({
      schema: String(t.schema || ''),
      name: String(t.name || ''),
      rows: num(t.rows),
      bytes: num(t.bytes),
      lastUsed: iso(t.lastUsed),
    })).filter(t => t.schema && t.name);
    const buckets = (Array.isArray(raw.buckets) ? raw.buckets : []).map(b => ({
      name: String(b.name || ''),
      files: num(b.files),
      bytes: num(b.bytes),
      createdAt: iso(b.createdAt),
      updatedAt: iso(b.updatedAt),
    })).filter(b => b.name);
    const logs = {
      signInHistory: { rows: num(raw.logs?.signInHistory?.rows), bytes: num(raw.logs?.signInHistory?.bytes) },
      queueArchives: { tables: num(raw.logs?.queueArchives?.tables), bytes: num(raw.logs?.queueArchives?.bytes) },
    };
    return { ok: true, inventory: { sourceRef: ref, tables, buckets, logs } };
  } catch (error) {
    return { ok: false, error: error?.status ? errorWord(error.status) : 'supabase_unreachable' };
  }
}

export async function fetchBucketFiles({ token, ref, bucket, limit = 250, run = runReadOnly }) {
  if (typeof ref !== 'string' || !REF_RE.test(ref)) return { ok: false, error: 'bad_ref' };
  const safeBucket = bucketRefFrom(bucket);
  if (!safeBucket) return { ok: false, error: 'bad_bucket' };
  try {
    const rows = await run({ token, projectRef: ref, query: buildBucketFilesSql(safeBucket, limit) });
    const raw = Array.isArray(rows) ? rows[0]?.payload : null;
    if (!raw || typeof raw !== 'object') return { ok: false, error: 'files_unreadable' };
    const files = (Array.isArray(raw.files) ? raw.files : []).map(f => ({
      name: String(f.name || ''),
      bytes: num(f.bytes),
      createdAt: iso(f.createdAt),
      updatedAt: iso(f.updatedAt),
      lastAccessedAt: iso(f.lastAccessedAt),
    })).filter(f => f.name);
    return { ok: true, bucket: safeBucket, total: num(raw.total), files };
  } catch (error) {
    return { ok: false, error: error?.status ? errorWord(error.status) : 'supabase_unreachable' };
  }
}
