/**
 * Cron & service log tables (Supabase-managed log/history data).
 * Excluded from backups by default; the "Include cron & service logs"
 * checkbox in Table exclusions turns them back on.
 * Non-log managed data (auth.users, storage.objects metadata, vault...) is
 * needed for a restore and is never touched by this policy.
 * Keep in sync with the is_log rule in src/console/data/portabase-size-estimate.sql.
 */
export const SERVICE_LOG_RULES = Object.freeze([
  { schema: 'cron', table: /^job_run_details$/ },
  { schema: 'net', table: /^(_http_response|http_request_queue)$/ },
  { schema: 'supabase_functions', table: /^hooks$/ },
  { schema: 'realtime', table: /^messages(_.+)?$/ },
  { schema: '_analytics', table: /.*/ },
  { schema: '_realtime', table: /.*/ },
  { schema: '_supavisor', table: /.*/ },
  { schema: 'auth', table: /^audit_log_entries$/ },
  { schema: 'pgmq', table: /^a_/ },
]);

function splitKey(key) {
  const raw = String(key || '').trim().replace(/"/g, '');
  const dot = raw.indexOf('.');
  if (dot < 0) return { schema: 'public', table: raw };
  return { schema: raw.slice(0, dot), table: raw.slice(dot + 1) };
}

export function isServiceLogTable(keyOrSchema, maybeTable) {
  const { schema, table } = maybeTable === undefined
    ? splitKey(keyOrSchema)
    : { schema: String(keyOrSchema || ''), table: String(maybeTable || '') };
  if (!table) return false;
  return SERVICE_LOG_RULES.some((r) => r.schema === schema && r.table.test(table));
}

function rowKey(row) {
  if (!row) return '';
  if (typeof row === 'string') return row;
  if (row.key) return row.key;
  if (row.name && String(row.name).includes('.')) return row.name;
  return `${row.schema || 'public'}.${row.objectName || row.name || ''}`;
}

function isTableRow(row) {
  return String(row?.objectType || 'TABLE').toUpperCase() !== 'BINARY';
}

/**
 * Apply the checkbox to a DatabaseScopeSelector `databases` array.
 * Off: log tables forced to mode 'skip' (0 MB, `--exclude-table`).
 * On: rows are returned exactly as the user picked them.
 * Pure; never mutates input.
 */
export function applyServiceLogPolicy(databases = [], includeServiceLogs = false) {
  if (!Array.isArray(databases) || includeServiceLogs) return databases;
  return databases.map((db) => {
    const tables = Array.isArray(db?.tables) ? db.tables : null;
    if (!tables || !tables.some((t) => isTableRow(t) && isServiceLogTable(rowKey(t)))) return db;
    return {
      ...db,
      tables: tables.map((t) => (isTableRow(t) && isServiceLogTable(rowKey(t))
        ? { ...t, mode: 'skip', serviceLogExcluded: true }
        : t)),
    };
  });
}

/** Size (MB) + count of log tables in a databases array, for helper text. */
export function summarizeServiceLogs(databases = []) {
  let sizeMb = 0;
  const keys = [];
  for (const db of Array.isArray(databases) ? databases : []) {
    for (const t of Array.isArray(db?.tables) ? db.tables : []) {
      if (!isTableRow(t) || !isServiceLogTable(rowKey(t))) continue;
      keys.push(rowKey(t));
      const mb = Number(t.sizeMb);
      if (Number.isFinite(mb) && mb > 0) sizeMb += mb;
    }
  }
  return { count: keys.length, sizeMb: Number(sizeMb.toFixed(2)), keys };
}

/** Log-table keys from a size inventory (table-sizer shape: rows with .key). */
export function serviceLogExcludeKeys(tables = []) {
  return (Array.isArray(tables) ? tables : []).map(rowKey).filter((k) => isServiceLogTable(k));
}

/**
 * Undo applyServiceLogPolicy on rows coming back from the selector so the
 * customer's own picks for log tables survive toggling the checkbox.
 */
export function restoreServiceLogModes(nextDatabases = [], previousDatabases = []) {
  if (!Array.isArray(nextDatabases)) return nextDatabases;
  const prevById = new Map((Array.isArray(previousDatabases) ? previousDatabases : []).map((d) => [d?.id, d]));
  return nextDatabases.map((db) => {
    if (!Array.isArray(db?.tables) || !db.tables.some((t) => t?.serviceLogExcluded)) return db;
    const prevTables = new Map((prevById.get(db.id)?.tables || []).map((t) => [rowKey(t), t]));
    return {
      ...db,
      tables: db.tables.map((t) => {
        if (!t?.serviceLogExcluded) return t;
        const { serviceLogExcluded, ...rest } = t;
        const prev = prevTables.get(rowKey(t));
        return prev ? { ...rest, mode: prev.mode } : rest;
      }),
    };
  });
}
