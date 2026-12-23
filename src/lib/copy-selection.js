/**
 * The optional exclusion file of a sealed copy (docs/SEALED-KEYS-PLAN.md). Shared by the browser (checked before
 * sealing) and the copier (checked again inside). Everything is included by default; rules only leave things out.
 */
const fail = code => { throw Object.assign(new Error(code), { code }); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const onlyKeys = (value, keys, code) => { if (Object.keys(value).some(k => !keys.includes(k))) fail(code); };

export const SELECTION_VERSION = 1;
/** Supabase-managed schemas: never named in a rule (keep in step with src/lib/project-check.js CHECK_MANAGED_SCHEMAS). */
export const MANAGED_SCHEMAS = new Set(['pg_catalog', 'information_schema', 'pg_toast', 'auth', 'storage', 'realtime', '_realtime',
  'extensions', 'graphql', 'graphql_public', 'vault', 'pgsodium', 'pgsodium_masks', 'supabase_functions', 'supabase_migrations',
  'net', 'cron', 'pgbouncer', '_analytics', 'pgtle', 'topology', 'tiger', 'tiger_data', 'pgmq']);
export const LOG_NAMES = Object.freeze({ signInHistory: 'auth.audit_log_entries', queueArchives: 'pgmq.a_*' });
const IDENT = '[A-Za-z_][A-Za-z0-9_$]{0,62}';
const TABLE_RULE_RE = new RegExp(`^(${IDENT})\\.(${IDENT}|\\*)$`);
const BUCKET_RE = /^[^\s/\\'"\u0000-\u001f]{1,100}$/;
const MAX_RULES = 1000;

/**
 * The optional exclusion file. Absent = copy everything.
 *   { "portabase_copy": 1, "only"?: "tables" | "objects",
 *     "exclude"?: [ { "table": "schema.name" | "schema.*" } | { "bucket": "id" } | { "file": "bucket/path" } | { "log": "signInHistory" | "queueArchives" } ] }
 */
export function parseSelection(raw) {
  const empty = { only: null, dumpMode: 'full', tables: [], tableData: [], buckets: [], files: [], logs: [] };
  if (raw === undefined || raw === null) return empty;
  if (!isObject(raw)) fail('invalid_selection');
  onlyKeys(raw, ['portabase_copy', 'only', 'dumpMode', 'exclude'], 'invalid_selection');
  if (raw.portabase_copy !== SELECTION_VERSION) fail('invalid_selection');
  if (raw.only !== undefined && !['tables', 'objects'].includes(raw.only)) fail('invalid_selection_only');
  if (raw.dumpMode !== undefined && !['full', 'schema-only', 'data-only'].includes(raw.dumpMode)) fail('invalid_selection_dump_mode');
  const rules = raw.exclude === undefined ? [] : raw.exclude;
  if (!Array.isArray(rules) || rules.length > MAX_RULES) fail('invalid_selection');
  const out = { ...empty, only: raw.only ?? null, dumpMode: raw.dumpMode ?? 'full' };
  for (const rule of rules) {
    if (!isObject(rule) || Object.keys(rule).length !== 1) fail('invalid_selection_rule');
    const [kind, value] = Object.entries(rule)[0];
    if (typeof value !== 'string') fail('invalid_selection_rule');
    if (kind === 'table' || kind === 'tableData') {
      const m = TABLE_RULE_RE.exec(value);
      if (!m) fail('invalid_selection_table');
      if (MANAGED_SCHEMAS.has(m[1]) || m[1].startsWith('pg_')) fail('selection_managed_schema');
      (kind === 'table' ? out.tables : out.tableData).push(value);
    } else if (kind === 'bucket') {
      if (!BUCKET_RE.test(value)) fail('invalid_selection_bucket');
      out.buckets.push(value);
    } else if (kind === 'file') {
      const slash = value.indexOf('/');
      if (value.length > 1200 || /[\u0000-\u001f]/.test(value) || slash < 1 || slash === value.length - 1 || !BUCKET_RE.test(value.slice(0, slash))) fail('invalid_selection_file');
      out.files.push(value);
    } else if (kind === 'log') {
      if (!Object.hasOwn(LOG_NAMES, value)) fail('invalid_selection_log');
      out.logs.push(value);
    } else fail('invalid_selection_rule');
  }
  for (const key of ['tables', 'tableData', 'buckets', 'files', 'logs']) out[key] = [...new Set(out[key])];
  return out;
}


/** The file as the customer wrote it (text) -> the same checked object, or throws { code }. */
export function parseSelectionText(text) {
  if (typeof text !== 'string' || !text.trim()) return parseSelection(undefined);
  if (text.length > 512 * 1024) fail('invalid_selection');
  let raw;
  try { raw = JSON.parse(text); } catch { fail('selection_not_json'); }
  return parseSelection(raw);
}

/** Plain words for the browser. */
export const SELECTION_ERROR_WORDS = {
  selection_not_json: 'The exclusion file is not valid JSON.',
  invalid_selection: 'The exclusion file must look like { "portabase_copy": 1, "exclude": [ ... ] }.',
  invalid_selection_only: '"only" must be "tables" or "objects".',
  invalid_selection_dump_mode: '"dumpMode" must be "full", "schema-only", or "data-only".',
  invalid_selection_rule: 'Each exclusion must name exactly one of: table, tableData, bucket, file, log.',
  invalid_selection_table: 'A table must be written as schema.table or schema.* (for example public.audit_events).',
  selection_managed_schema: 'Supabase’s own schemas (auth, storage and similar) cannot be excluded.',
  invalid_selection_bucket: 'A bucket name is not valid.',
  invalid_selection_file: 'A file must be written as bucket/path/to/file.',
  invalid_selection_log: 'A log must be "signInHistory" or "queueArchives".',
};
