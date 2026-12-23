/**
 * What one source project holds, for the Copy selector. Fixed read-only queries
 * through the Supabase Management API, using the source slot's own sign-in. Sizes,
 * table names and file names go to the customer who owns the project; never row data.
 */
export const MAX_EXCLUDED_OBJECTS = 1000;
export const FILE_PAGE_SIZE = 100;
const BUCKET_RE = /^[^\s/\\'"\u0000-\u001f]{1,100}$/;
/**
 * Log tables a hosted copy still carries (other service logs are skipped by the copier already):
 * Auth sign-in history and pgmq queue archives. The customer may leave these out; nothing else
 * can be named as a table to exclude.
 */
export const COPY_LOG_TABLE_RE = /^(auth\.audit_log_entries|pgmq\.a_[a-z0-9_]{1,60})$/;
export const MAX_EXCLUDED_LOG_TABLES = 200;
const SKIP_SCHEMAS = ['pg_catalog', 'information_schema', 'pg_toast', 'auth', 'storage', 'realtime', '_realtime', 'extensions',
  'graphql', 'graphql_public', 'vault', 'pgsodium', 'pgsodium_masks', 'supabase_functions', 'supabase_migrations', 'net', 'cron',
  'pgbouncer', '_analytics'];

export const INVENTORY_SQL = `SELECT json_build_object(
  'dbBytes', pg_database_size(current_database()),
  'tables', (SELECT coalesce(json_agg(t ORDER BY t.bytes DESC), '[]'::json) FROM (
    SELECT n.nspname AS schema, c.relname AS name, pg_total_relation_size(c.oid) AS bytes, c.reltuples::bigint AS rows
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND n.nspname <> ALL (ARRAY[${SKIP_SCHEMAS.map(s => `'${s}'`).join(',')}])) t),
  'buckets', (SELECT coalesce(json_agg(b ORDER BY b.bytes DESC), '[]'::json) FROM (
    SELECT s.id, count(o.id)::int AS files, coalesce(sum((o.metadata->>'size')::bigint), 0)::bigint AS bytes
    FROM storage.buckets s LEFT JOIN storage.objects o ON o.bucket_id = s.id GROUP BY s.id) b),
  'logs', (SELECT coalesce(json_agg(l ORDER BY l.bytes DESC), '[]'::json) FROM (
    SELECT n.nspname AS schema, c.relname AS name, pg_total_relation_size(c.oid) AS bytes, c.reltuples::bigint AS rows
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p') AND NOT c.relispartition
      AND ((n.nspname = 'auth' AND c.relname = 'audit_log_entries') OR (n.nspname = 'pgmq' AND c.relname ~ '^a_[a-z0-9_]{1,60}$'))) l)
) AS inventory`;

/** One project's whole size (database + all Storage files), for the source project list preview. */
export const PROJECT_SIZE_SQL = `SELECT pg_database_size(current_database())::text AS db,
  (SELECT coalesce(sum((metadata->>'size')::bigint), 0) FROM storage.objects)::text AS files`;
/** Projects measured per request, all at once; the browser asks in batches so each call stays short. */
export const MAX_SIZE_REFS = 10;
export const SIZE_TIMEOUT_MS = 7000;

/** { db, files } in bytes from one PROJECT_SIZE_SQL row, or null when it does not read as two counts. */
export function projectSizeParts(row) {
  const db = Number(row?.db), files = Number(row?.files);
  return Number.isSafeInteger(db) && Number.isSafeInteger(files) && db >= 0 && files >= 0 ? { db, files } : null;
}

/** Size in bytes from one PROJECT_SIZE_SQL row, or null when it does not read as two counts. */
export function projectSizeBytes(row) {
  const parts = projectSizeParts(row);
  return parts ? parts.db + parts.files : null;
}

const literal = value => `'${String(value).replace(/'/g, "''")}'`;
const likeText = value => String(value).replace(/[\\%_]/g, '\\$&');

export function filesSql({ bucket, search = '', offset = 0 }) {
  const match = search ? ` AND name ILIKE ${literal(`%${likeText(search)}%`)} ESCAPE '\\'` : '';
  return `SELECT name, coalesce((metadata->>'size')::bigint, 0) AS bytes FROM storage.objects
    WHERE bucket_id = ${literal(bucket)}${match} ORDER BY name LIMIT ${FILE_PAGE_SIZE + 1} OFFSET ${offset}`;
}

export const validBucket = value => typeof value === 'string' && BUCKET_RE.test(value);

/** The browser's exclusions, strictly checked. null = refuse the request. */
export function parseExclude(raw) {
  if (raw === undefined || raw === null) return { excludeBuckets: [], excludeObjects: [], excludeTables: [] };
  if (typeof raw !== 'object' || Array.isArray(raw)) return null;
  const { buckets = [], objects = [], tables = [] } = raw;
  if (!Array.isArray(tables) || tables.length > MAX_EXCLUDED_LOG_TABLES) return null;
  if (!tables.every(t => typeof t === 'string' && COPY_LOG_TABLE_RE.test(t))) return null;
  if (!Array.isArray(buckets) || !Array.isArray(objects) || buckets.length > 500 || objects.length > MAX_EXCLUDED_OBJECTS) return null;
  if (!buckets.every(validBucket)) return null;
  const fine = value => typeof value === 'string' && value.length <= 1200 && !/[\u0000-\u001f]/.test(value)
    && value.includes('/') && validBucket(value.slice(0, value.indexOf('/'))) && value.indexOf('/') < value.length - 1;
  if (!objects.every(fine)) return null;
  return { excludeBuckets: [...new Set(buckets)], excludeObjects: [...new Set(objects)], excludeTables: [...new Set(tables)] };
}

/** One fixed query on the customer's project, on Supabase's read-only route. */
export async function runReadOnly({ token, projectRef, query, fetchImpl = globalThis.fetch, timeoutMs = 20000 }) {
  const response = await fetchImpl(`https://api.supabase.com/v1/projects/${projectRef}/database/query/read-only`, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query }),
  });
  if (!response.ok) throw Object.assign(new Error('inventory_unavailable'), { code: 'inventory_unavailable', status: response.status });
  return response.json();
}

export function summarizeInventory(raw) {
  const inv = raw?.inventory;
  const count = value => { const n = Number(value); return Number.isFinite(n) && n >= 0 ? n : null; };
  const dbBytes = count(inv?.dbBytes);
  if (dbBytes === null || !Array.isArray(inv?.tables) || !Array.isArray(inv?.buckets)) {
    throw Object.assign(new Error('inventory_unavailable'), { code: 'inventory_unavailable' });
  }
  return {
    dbBytes,
    tables: inv.tables.map(t => ({ schema: String(t.schema), name: String(t.name), bytes: count(t.bytes) ?? 0, rows: count(t.rows) })),
    buckets: inv.buckets.map(b => ({ id: String(b.id), files: count(b.files) ?? 0, bytes: count(b.bytes) ?? 0 })),
    logs: (Array.isArray(inv.logs) ? inv.logs : []).map(t => ({ schema: String(t.schema), name: String(t.name), bytes: count(t.bytes) ?? 0, rows: count(t.rows) }))
      .filter(t => COPY_LOG_TABLE_RE.test(`${t.schema}.${t.name}`)),
  };
}
