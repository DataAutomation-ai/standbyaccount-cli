/**
 * pgmq queues in the fan-out copy.
 *
 * The pgmq schema is a platform schema, so the engine's dumps skip it, and
 * its q_/a_ tables may be extension members, which pg_dump does not dump as
 * data either. The real run lost every queue this way. This adds a pgmq
 * section to backup.sql, generic over whatever pgmq.meta lists (no names in
 * code):
 *
 *   CREATE EXTENSION IF NOT EXISTS "pgmq";
 *   per queue: create it only if pgmq.meta lacks it, via pgmq.create /
 *     create_unlogged / create_partitioned matching is_unlogged /
 *     is_partitioned (idempotent on a destination that already has it)
 *   per existing q_/a_ table: COPY rows in, then reset the msg_id identity
 *     sequence to max(msg_id)
 *
 * Source access is read-only catalog/meta queries and COPY ... TO STDOUT.
 * With --clean-target, the clean phase calls pgmq.drop_queue for the queues
 * the backup reloads (pgmq itself and its tables are never dropped or
 * truncated individually); this section then recreates them.
 */
const fail = code => { throw Object.assign(new Error(code), { code }); };

/** pgmq's own limit: lowercase identifier text, short enough for q_/a_ prefixes. */
export const QUEUE_NAME = /^[a-z0-9_]{1,47}$/;
export const PGMQ_TABLE = /^[qa]_[a-z0-9_]{1,47}$/;

export const PGMQ_VERSION_SQL = "SELECT coalesce((SELECT extversion FROM pg_extension WHERE extname = 'pgmq'), '')";
// to_jsonb keeps this working across pgmq versions whose meta columns differ.
export const PGMQ_META_SQL = "SELECT coalesce(json_agg(to_jsonb(m) ORDER BY m.queue_name), '[]')::text FROM pgmq.meta m";

export function columnsSql(table) {
  if (!PGMQ_TABLE.test(table)) fail('pgmq_table_unsupported');
  return `SELECT CASE WHEN to_regclass('pgmq.${table}') IS NULL THEN 'null' ELSE coalesce((SELECT json_agg(attname ORDER BY attnum)`
    + ` FROM pg_attribute WHERE attrelid = to_regclass('pgmq.${table}') AND attnum > 0 AND NOT attisdropped AND attgenerated = ''), '[]')::text END`;
}

const quoteIdent = name => `"${name.replaceAll('"', '""')}"`;
const columnList = columns => columns.map(quoteIdent).join(', ');

export function copyOutSql(table, columns) {
  if (!PGMQ_TABLE.test(table)) fail('pgmq_table_unsupported');
  return `COPY (SELECT ${columnList(columns)} FROM "pgmq".${quoteIdent(table)}) TO STDOUT`;
}

/** Normalised queue list from pgmq.meta rows; unknown flags default to false. */
export function parseQueues(metaRows) {
  if (!Array.isArray(metaRows)) fail('pgmq_meta_unreadable');
  return metaRows.map(row => {
    const name = row?.queue_name;
    if (typeof name !== 'string' || !QUEUE_NAME.test(name)) fail('pgmq_queue_name_unsupported');
    return { name, partitioned: row.is_partitioned === true, unlogged: row.is_unlogged === true };
  });
}

export const queueTables = queue => [`q_${queue.name}`, `a_${queue.name}`];

/** Idempotent create: only when pgmq.meta does not list the queue yet. */
export function queueCreateSql(queue) {
  if (!QUEUE_NAME.test(queue.name)) fail('pgmq_queue_name_unsupported');
  const fn = queue.partitioned ? 'create_partitioned' : queue.unlogged ? 'create_unlogged' : 'create';
  return `DO $portabase_pgmq$ BEGIN IF NOT EXISTS (SELECT 1 FROM pgmq.meta WHERE queue_name = '${queue.name}') THEN `
    + `PERFORM pgmq.${fn}('${queue.name}'); END IF; END $portabase_pgmq$;`;
}

export function copyInHeader(table, columns) {
  if (!PGMQ_TABLE.test(table)) fail('pgmq_table_unsupported');
  return `COPY "pgmq".${quoteIdent(table)} (${columnList(columns)}) FROM stdin;`;
}

/** Reset the msg_id identity sequence (q_ tables); a no-op when there is none (a_ tables). */
export function resetSequenceSql(table) {
  if (!PGMQ_TABLE.test(table)) fail('pgmq_table_unsupported');
  return `SELECT setval(pg_get_serial_sequence('pgmq.${table}', 'msg_id'), coalesce(max("msg_id"), 1), max("msg_id") IS NOT NULL)`
    + ` FROM "pgmq".${quoteIdent(table)} WHERE pg_get_serial_sequence('pgmq.${table}', 'msg_id') IS NOT NULL;`;
}

export const PGMQ_SECTION_HEADER = '-- portabase: pgmq queues (recreated if missing, rows loaded, msg_id sequences reset)';

/** db_verify scope inside pgmq: meta and top-level q_/a_ tables only (extension internals differ by version). */
export const PGMQ_INVENTORY_FILTER = "(n.nspname = 'pgmq' AND c.relkind IN ('r','p') AND NOT c.relispartition AND (c.relname = 'meta' OR c.relname ~ '^[qa]_'))";
