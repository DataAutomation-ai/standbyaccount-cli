/**
 * Object picker inside the sealed copier (docs/OBJECT-PICKER-PLAN.md). Shared by the copier (builds the inventory)
 * and the browser (shows it, builds the selection). Nothing here talks to a network.
 *
 * The inventory is read inside the attested copier and sealed to the customer's browser tab; the selection is sealed
 * back to the copier. Both are checked strictly on arrival: exact keys, bounded sizes, names as plain strings.
 * The selection is the standard exclusion file of src/lib/copy-selection.js (everything is copied unless left out).
 */
import { MANAGED_SCHEMAS, SELECTION_VERSION, parseSelection } from './copy-selection.js';

const fail = code => { throw Object.assign(new Error(code), { code }); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keysAre = (value, keys) => isObject(value) && Object.keys(value).sort().join(',') === [...keys].sort().join(',');

export const INVENTORY_KIND = 'pb-inventory';
export const PICK_KIND = 'pb-pick';
export const INVENTORY_VERSION = 1;
/** How long the copier waits for the customer's picks before it stops (nothing copied, nothing billed). */
export const PICK_WAIT_MS = 10 * 60_000;
export const MAX_INVENTORY_TABLES = 2000;
export const MAX_INVENTORY_BUCKETS = 500;
/** Same cap as copy-selection.js MAX_RULES: more separate rules than this must be whole schemas instead. */
export const MAX_PICK_RULES = 1000;
const MAX_NAME = 128;
/** A name a selection rule can carry (copy-selection.js TABLE_RULE_RE); other tables are shown but always copied. */
const RULE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const BUCKET_RULE_RE = /^[^\s/\\'"\u0000-\u001f]{1,100}$/;
const REF_RE = /^[a-z0-9]{20}$/;

const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : null);
const name = value => (typeof value === 'string' && value.length > 0 && value.length <= MAX_NAME && !/[\u0000-\u001f]/.test(value) ? value : null);

/** True when a table can be left out by a rule (Supabase's own schemas and odd names are always copied). */
export const tableExcludable = (schema, table) => RULE_IDENT_RE.test(schema) && RULE_IDENT_RE.test(table)
  && !MANAGED_SCHEMAS.has(schema) && !schema.startsWith('pg_');
export const bucketExcludable = id => BUCKET_RULE_RE.test(id);

/**
 * The copier's raw read (SOURCE_INVENTORY_SQL in cloud/enclave-job/sealed-copy.mjs) -> the inventory it seals.
 *   raw = { tables: [[schema, name, rowsEstimate, bytes]], buckets: [[id, files, bytes]], signInHistory: bytes|null,
 *           queueArchives: bytes|null }
 * Supabase's own schemas are dropped (they are always copied). Over the caps the list is cut and marked truncated.
 */
export function buildInventory(raw, sourceRef) {
  if (!REF_RE.test(sourceRef || '')) fail('invalid_source');
  if (!isObject(raw) || !Array.isArray(raw.tables) || !Array.isArray(raw.buckets)) fail('inventory_unreadable');
  const bySchema = new Map();
  let tables = 0, truncated = false;
  for (const row of raw.tables) {
    if (!Array.isArray(row)) continue;
    const [schema, table] = [name(row[0]), name(row[1])];
    if (!schema || !table || MANAGED_SCHEMAS.has(schema) || schema.startsWith('pg_')) continue;
    if (tables >= MAX_INVENTORY_TABLES) { truncated = true; break; }
    if (!bySchema.has(schema)) bySchema.set(schema, []);
    bySchema.get(schema).push([table, count(row[2]) ?? 0, count(row[3]) ?? 0]);
    tables++;
  }
  const buckets = [];
  for (const row of raw.buckets) {
    if (!Array.isArray(row) || !name(row[0])) continue;
    if (buckets.length >= MAX_INVENTORY_BUCKETS) { truncated = true; break; }
    buckets.push([row[0], count(row[1]) ?? 0, count(row[2]) ?? 0]);
  }
  return {
    kind: INVENTORY_KIND, v: INVENTORY_VERSION, source: sourceRef,
    schemas: [...bySchema.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([schema, list]) => ({ name: schema, tables: list.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)) })),
    buckets: buckets.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
    logs: { signInHistory: count(raw.signInHistory), queueArchives: count(raw.queueArchives) },
    truncated,
  };
}

/** Strict check of a sealed inventory (browser side, after opening it). Returns it, or throws invalid_inventory. */
export function parseInventory(value, { sourceRef = null } = {}) {
  const bad = () => fail('invalid_inventory');
  if (!keysAre(value, ['kind', 'v', 'source', 'schemas', 'buckets', 'logs', 'truncated'])) bad();
  if (value.kind !== INVENTORY_KIND || value.v !== INVENTORY_VERSION || !REF_RE.test(value.source || '')) bad();
  if (sourceRef && value.source !== sourceRef) fail('inventory_wrong_project');
  if (typeof value.truncated !== 'boolean' || !Array.isArray(value.schemas) || !Array.isArray(value.buckets)) bad();
  let tables = 0;
  for (const schema of value.schemas) {
    if (!keysAre(schema, ['name', 'tables']) || !name(schema.name) || !Array.isArray(schema.tables)) bad();
    for (const t of schema.tables) {
      if (!Array.isArray(t) || t.length !== 3 || !name(t[0]) || count(t[1]) === null || count(t[2]) === null) bad();
      if (++tables > MAX_INVENTORY_TABLES) bad();
    }
  }
  if (value.buckets.length > MAX_INVENTORY_BUCKETS) bad();
  for (const b of value.buckets) if (!Array.isArray(b) || b.length !== 3 || !name(b[0]) || count(b[1]) === null || count(b[2]) === null) bad();
  if (!keysAre(value.logs, ['signInHistory', 'queueArchives'])) bad();
  for (const k of ['signInHistory', 'queueArchives']) if (value.logs[k] !== null && count(value.logs[k]) === null) bad();
  return value;
}

/**
 * The same read the sealed copier runs (SOURCE_INVENTORY_SQL in cloud/enclave-job/sealed-copy.mjs; a test keeps them
 * identical), for the customer to run in their own Supabase SQL editor. Read-only: one SELECT that returns one JSON value.
 */
export const MANUAL_INVENTORY_SQL = `select json_build_object(
  'tables', coalesce((select json_agg(json_build_array(n.nspname, c.relname, greatest(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid))
      order by n.nspname, c.relname)
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p') and not c.relispartition and n.nspname not like 'pg\\_%'
      and n.nspname <> all (array[${[...MANAGED_SCHEMAS].map(s => `'${s}'`).join(',')}])), '[]'::json),
  'buckets', coalesce((select json_agg(json_build_array(b.id, coalesce(o.files, 0), coalesce(o.bytes, 0)) order by b.id)
    from storage.buckets b left join (select bucket_id, count(*) as files,
      sum(case when (metadata->>'size') ~ '^[0-9]{1,18}$' then (metadata->>'size')::bigint else 0 end) as bytes
      from storage.objects group by bucket_id) o on o.bucket_id = b.id), '[]'::json),
  'signInHistory', pg_total_relation_size(to_regclass('auth.audit_log_entries')),
  'queueArchives', (select sum(pg_total_relation_size(c.oid))::bigint from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'pgmq' and c.relname like 'a\\_%' and c.relkind in ('r','p')))::text`;

const MAX_PASTE = 2_000_000;

/**
 * What the customer pastes back from the Supabase SQL editor -> the inventory the picker shows. The paste can be the bare
 * JSON, the cell with its column header, or a CSV-quoted cell ("{""tables"":..."). Throws paste_unreadable / invalid_source.
 */
export function parseInventoryPaste(text, sourceRef) {
  if (typeof text !== 'string' || !text.trim() || text.length > MAX_PASTE) fail('paste_unreadable');
  const from = text.indexOf('{'), to = text.lastIndexOf('}');
  if (from < 0 || to <= from) fail('paste_unreadable');
  const body = text.slice(from, to + 1);
  let raw = null;
  for (const candidate of [body, body.replace(/""/g, '"')]) {
    try { const value = JSON.parse(candidate); if (isObject(value)) { raw = value; break; } } catch { /* try the next form */ }
  }
  if (!raw) fail('paste_unreadable');
  try { return buildInventory(raw, sourceRef); }
  catch (err) { throw Object.assign(new Error(err.code || 'paste_unreadable'), { code: err.code === 'invalid_source' ? 'invalid_source' : 'paste_unreadable' }); }
}

export const tableId = (schema, table) => `${schema}.${table}`;

/**
 * The customer's picks -> the standard exclusion file.
 *   picks = { skipTables: Set<"schema.table">, skipBuckets: Set<id>, skipLogs: Set<'signInHistory'|'queueArchives'> }
 * A schema whose every table is skipped becomes "schema.*" (tables added there later are left out too).
 * Tables or buckets that a rule cannot name are never skipped. Returns null when nothing is left out.
 */
export function buildSelection(inventory, { skipTables = new Set(), skipBuckets = new Set(), skipFiles = new Set(), skipLogs = new Set() } = {}) {
  const exclude = [];
  for (const schema of inventory.schemas) {
    const excludable = schema.tables.filter(([t]) => tableExcludable(schema.name, t));
    const skipped = excludable.filter(([t]) => skipTables.has(tableId(schema.name, t)));
    if (!skipped.length) continue;
    if (!inventory.truncated && skipped.length === schema.tables.length) exclude.push({ table: `${schema.name}.*` });
    else for (const [t] of skipped) exclude.push({ table: tableId(schema.name, t) });
  }
  for (const [id] of inventory.buckets) if (skipBuckets.has(id) && bucketExcludable(id)) exclude.push({ bucket: id });
  for (const filePath of [...skipFiles].sort()) {
    const slash = String(filePath).indexOf('/');
    const bucket = slash > 0 ? filePath.slice(0, slash) : '';
    if (!bucket || skipBuckets.has(bucket)) continue;
    exclude.push({ file: filePath });
  }
  for (const log of ['signInHistory', 'queueArchives']) if (skipLogs.has(log) && inventory.logs[log] !== null) exclude.push({ log });
  if (!exclude.length) return null;
  if (exclude.length > MAX_PICK_RULES) fail('pick_too_many_rules');
  const selection = { portabase_copy: SELECTION_VERSION, exclude };
  parseSelection(selection); // same check the copier runs: never send a file it would refuse
  return selection;
}

/**
 * Selection rules (from a setup template) -> the picker's ticks. Rules that name things not in this inventory, or things
 * a rule cannot leave out, are ignored: the customer sees only what really exists and reviews it before continuing.
 */
export function picksFromRules(inventory, rules) {
  const skipTables = new Set(), skipBuckets = new Set(), skipFiles = new Set(), skipLogs = new Set();
  for (const rule of Array.isArray(rules) ? rules : []) {
    if (!isObject(rule)) continue;
    if (typeof rule.table === 'string') {
      const dot = rule.table.indexOf('.'), schemaName = rule.table.slice(0, dot), tableName = rule.table.slice(dot + 1);
      const schema = dot > 0 ? inventory.schemas.find(s => s.name === schemaName) : null;
      if (!schema) continue;
      for (const [t] of schema.tables) if ((tableName === '*' || t === tableName) && tableExcludable(schema.name, t)) skipTables.add(tableId(schema.name, t));
    } else if (typeof rule.bucket === 'string') {
      if (inventory.buckets.some(([id]) => id === rule.bucket) && bucketExcludable(rule.bucket)) skipBuckets.add(rule.bucket);
    } else if (typeof rule.file === 'string' && rule.file.includes('/')) {
      const bucket = rule.file.slice(0, rule.file.indexOf('/'));
      if (inventory.buckets.some(([id]) => id === bucket)) skipFiles.add(rule.file);
    } else if (typeof rule.log === 'string') {
      if (['signInHistory', 'queueArchives'].includes(rule.log) && inventory.logs[rule.log] !== null && inventory.logs[rule.log] !== undefined) skipLogs.add(rule.log);
    }
  }
  return { skipTables, skipBuckets, skipFiles, skipLogs };
}

/** How the picker can order its table list. 'schema' is the grouped view; the other two are one flat list. */
export const TABLE_SORTS = ['schema', 'name', 'size'];
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** Case-blind first so "Orders" sits beside "orders"; the exact text breaks ties so the order never wobbles. */
const byText = (a, b) => cmp(a.toLowerCase(), b.toLowerCase()) || cmp(a, b);

/**
 * Every table as one flat list [{ schema, table, rows, bytes }] in the asked order. Display only: it never changes
 * what is left out. Equal sizes fall back to name order whichever way the list runs.
 */
export function sortTables(inventory, key = 'schema', descending = false) {
  if (!TABLE_SORTS.includes(key)) fail('invalid_sort');
  const list = inventory.schemas.flatMap(s => s.tables.map(([table, rows, bytes]) => ({ schema: s.name, table, rows, bytes })));
  const byName = (a, b) => cmp(a.table.toLowerCase(), b.table.toLowerCase()) || byText(a.schema, b.schema) || cmp(a.table, b.table);
  const order = { schema: (a, b) => byText(a.schema, b.schema) || byText(a.table, b.table), name: byName, size: (a, b) => a.bytes - b.bytes }[key];
  return list.sort((a, b) => { const d = order(a, b); return (descending ? -d : d) || byName(a, b); });
}

/** Bytes in the inventory and bytes the picks keep (database estimate + Storage). */
export function pickTotals(inventory, { skipTables = new Set(), skipBuckets = new Set(), skipLogs = new Set() } = {}) {
  let all = 0, kept = 0, tables = 0, keptTables = 0;
  for (const schema of inventory.schemas) {
    for (const [t, , bytes] of schema.tables) {
      all += bytes; tables++;
      if (!(skipTables.has(tableId(schema.name, t)) && tableExcludable(schema.name, t))) { kept += bytes; keptTables++; }
    }
  }
  let files = 0, keptFiles = 0;
  for (const [id, n, bytes] of inventory.buckets) {
    all += bytes; files += n;
    if (!(skipBuckets.has(id) && bucketExcludable(id))) { kept += bytes; keptFiles += n; }
  }
  for (const log of ['signInHistory', 'queueArchives']) {
    const bytes = inventory.logs[log] || 0;
    all += bytes;
    if (!skipLogs.has(log)) kept += bytes;
  }
  return { allBytes: all, keptBytes: kept, tables, keptTables, files, keptFiles };
}

/** The pick the browser seals back: { kind, v, selection|null }. Strictly checked by the copier. */
export function pickPayload(selection) {
  if (selection !== null) parseSelection(selection);
  return { kind: PICK_KIND, v: INVENTORY_VERSION, selection };
}

export function parsePickPayload(value) {
  if (!keysAre(value, ['kind', 'v', 'selection']) || value.kind !== PICK_KIND || value.v !== INVENTORY_VERSION) fail('invalid_pick');
  if (value.selection === null) return { selection: null, parsed: parseSelection(undefined) };
  let parsed;
  try { parsed = parseSelection(value.selection); } catch { fail('invalid_pick'); }
  return { selection: value.selection, parsed };
}

/** Format byte sizes in megabytes with comma grouping and 1 decimal place (e.g. "0.0 MB", "< 0.1 MB", "14.6 MB", "2,406.4 MB", "9,999.9 MB"). */
export function formatMbGb(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0.0 MB';
  const mb = bytes / (1024 ** 2);
  if (mb < 0.05) return '< 0.1 MB';
  return `${mb.toLocaleString('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 })} MB`;
}

/** Roll up table bytes and counts per schema: Map<schemaName, { bytes, rows, tables }>. */
export function schemaTotals(inventory) {
  const out = new Map();
  for (const s of inventory?.schemas || []) {
    let bytes = 0, rows = 0;
    for (const [, r, b] of s.tables || []) { rows += r || 0; bytes += b || 0; }
    out.set(s.name, { bytes, rows, tables: (s.tables || []).length });
  }
  return out;
}

const tsOf = iso => { const t = iso ? Date.parse(iso) : NaN; return Number.isFinite(t) ? t : -1; };

/** Sort rich browser tables by schema, name, size, or lastUsed date. */
export function sortBrowserTables(tables, key = 'size', descending = true) {
  const byName = (a, b) => byText(a.name, b.name) || byText(a.schema, b.schema);
  const cmpFn = {
    schema: (a, b) => byText(a.schema, b.schema) || byText(a.name, b.name),
    name: byName,
    size: (a, b) => (a.bytes || 0) - (b.bytes || 0),
    lastUsed: (a, b) => tsOf(a.lastUsed) - tsOf(b.lastUsed),
  }[key] || byName;
  return [...(tables || [])].sort((a, b) => { const d = cmpFn(a, b); return (descending ? -d : d) || byName(a, b); });
}

/** Sort storage buckets by name, size, files, createdAt, or updatedAt. */
export function sortBrowserBuckets(buckets, key = 'size', descending = true) {
  const byName = (a, b) => byText(a.name, b.name);
  const cmpFn = {
    name: byName,
    size: (a, b) => (a.bytes || 0) - (b.bytes || 0),
    files: (a, b) => (a.files || 0) - (b.files || 0),
    createdAt: (a, b) => tsOf(a.createdAt) - tsOf(b.createdAt),
    updatedAt: (a, b) => tsOf(a.updatedAt) - tsOf(b.updatedAt),
  }[key] || byName;
  return [...(buckets || [])].sort((a, b) => { const d = cmpFn(a, b); return (descending ? -d : d) || byName(a, b); });
}

/** Sort storage files inside a bucket by name, size, createdAt, or lastAccessedAt. */
export function sortBrowserFiles(files, key = 'size', descending = true) {
  const byName = (a, b) => byText(a.name, b.name);
  const cmpFn = {
    name: byName,
    size: (a, b) => (a.bytes || 0) - (b.bytes || 0),
    createdAt: (a, b) => tsOf(a.createdAt) - tsOf(b.createdAt),
    lastAccessedAt: (a, b) => tsOf(a.lastAccessedAt || a.updatedAt) - tsOf(b.lastAccessedAt || b.updatedAt),
  }[key] || byName;
  return [...(files || [])].sort((a, b) => { const d = cmpFn(a, b); return (descending ? -d : d) || byName(a, b); });
}

/** Convert OAuth lookup inventory JSON ({ sourceRef, tables, buckets, logs }) into the picker's canonical inventory shape. */
export function browserInventoryToPicker(raw) {
  const tables = (raw?.tables || []).map(t => [t.schema, t.name, t.rows || 0, t.bytes || 0]);
  const buckets = (raw?.buckets || []).map(b => [b.name, b.files || 0, b.bytes || 0]);
  return buildInventory({
    tables,
    buckets,
    signInHistory: raw?.logs?.signInHistory?.bytes ?? null,
    queueArchives: raw?.logs?.queueArchives?.bytes ?? null,
  }, raw?.sourceRef || '');
}
