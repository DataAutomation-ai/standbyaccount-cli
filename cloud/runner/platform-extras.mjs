/**
 * Platform-schema extras in the fan-out copy (docs/OAUTH-APP-SPLIT.md sits next to the scope side of this; the plan is
 * C:\Users\ryanh\.claude\plans\serialized-noodling-ocean.md, Track A).
 *
 * pg_dump leaves out everything that lives in a Supabase-owned schema, and with it the things a customer wrote there:
 *   - triggers on auth / storage / realtime tables (the "create a profile when someone signs up" trigger on auth.users)
 *   - row level security policies on storage.* and realtime.messages (Storage access rules, private Realtime channels)
 *   - pg_cron jobs (the `cron` schema is excluded)
 *   - the migration history in supabase_migrations
 * This module reads each of them from the SOURCE (read-only catalog queries, the same way pgmq.mjs does) and adds one section
 * to backup.sql, after every ordinary object exists, so a trigger finds its function and a policy finds its helper.
 *
 * Every restore statement is wrapped in `DO ... EXCEPTION WHEN OTHERS THEN RAISE NOTICE USING ERRCODE = 'PB00x'`: one item
 * Supabase will not let the restoring role create is counted and the rest still load. db_verify then compares what the
 * destination holds with what the source had, so a skipped item is a visible mismatch and never a silent loss.
 *
 * SQL text that comes from the source's own catalog (trigger definitions, policy expressions, cron commands) is built by the
 * SOURCE server with %I / %L / pg_get_triggerdef, never by string work here. Cron commands may hold secrets: they are never
 * logged and never leave the copier; only counts and md5 keys do.
 */
import { PLATFORM_SCHEMA_EXCLUDES } from '../../utility/portabase-core.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Supabase-owned tables a customer attaches triggers to, and where customers write policies. */
export const TRIGGER_SCHEMAS = Object.freeze(['auth', 'storage', 'realtime']);
export const POLICY_SCHEMAS = Object.freeze(['storage', 'realtime']);
/**
 * A trigger on a platform table is Supabase's own when its function lives in a platform schema. The `extensions` schema is
 * the exception: extension helpers such as moddatetime live there and customers do use them in triggers.
 */
export const PLATFORM_FUNCTION_SCHEMAS = Object.freeze(PLATFORM_SCHEMA_EXCLUDES.filter(name => !name.includes('*') && name !== 'extensions'));

/** One fixed SQLSTATE per kind: psql runs with VERBOSITY=sqlstate, so the code is all the log shows (PB001 owners, PB002 grants). */
export const EXTRAS_SKIP_CODES = Object.freeze({ trigger: 'PB004', policy: 'PB005', cron: 'PB006', migration: 'PB007' });
export const EXTRAS_KINDS = Object.freeze(Object.keys(EXTRAS_SKIP_CODES));
export const EXTRAS_SKIPPED_MARKER = 'portabase_extra_skipped';
export const EXTRAS_SECTION_HEADER = '-- portabase: platform-schema extras (triggers and policies on Supabase-owned tables, cron jobs, migration history)';

const TAG = '$portabase_extra$';
const literal = text => `'${String(text).replaceAll("'", "''")}'`;
const quoteIdent = name => `"${String(name).replaceAll('"', '""')}"`;
const qualified = (schema, name) => `${quoteIdent(schema)}.${quoteIdent(name)}`;
const inList = names => names.map(literal).join(', ');

/** Text that goes inside a dollar-quoted DO body: it may not be able to end the quote early. */
const safeBody = text => {
  if (typeof text !== 'string' || !text.length || text.includes(TAG) || text.includes('\0')) fail('extras_unsupported');
  return text;
};

/** One restore statement that may fail without stopping the load: it is counted by its kind's SQLSTATE instead. */
export function tolerantSql(kind, body, { declare = '' } = {}) {
  if (!EXTRAS_SKIP_CODES[kind]) fail('extras_unsupported');
  return `DO ${TAG} ${declare ? `DECLARE ${declare} ` : ''}BEGIN ${safeBody(body)} EXCEPTION WHEN OTHERS THEN RAISE NOTICE USING ERRCODE = '${EXTRAS_SKIP_CODES[kind]}', MESSAGE = '${EXTRAS_SKIPPED_MARKER}'; END ${TAG};`;
}

/** The pattern psql's NOTICE lines match, per kind (psql prints `NOTICE:  PB004` with VERBOSITY=sqlstate). */
export const skipPattern = kind => new RegExp(`NOTICE:\\s+(?:${EXTRAS_SKIP_CODES[kind]}\\b|.*${EXTRAS_SKIPPED_MARKER})`);
/** The same four counters, for restoreDatabase to fill line by line. */
export const newSkipCounters = () => Object.fromEntries(EXTRAS_KINDS.map(kind => [kind, { pattern: skipPattern(kind), count: 0 }]));

const isRows = value => Array.isArray(value);
const text = value => typeof value === 'string' && value.length > 0;
const jsonRows = (raw, code) => {
  let rows;
  try { rows = JSON.parse(String(raw || '').trim() || '[]'); } catch { fail(code); }
  if (!isRows(rows)) fail(code);
  return rows;
};

// ---------------------------------------------------------------- triggers

/** Triggers on platform tables whose function is not Supabase's own. The definition is the server's own pg_get_triggerdef. */
export const TRIGGERS_SQL = `/* pb:extras:triggers */ SELECT coalesce(json_agg(json_build_object('schema', n.nspname, 'table', c.relname, 'name', t.tgname,`
  + ` 'def', pg_get_triggerdef(t.oid)) ORDER BY n.nspname, c.relname, t.tgname), '[]')::text`
  + ` FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace`
  + ` JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace pn ON pn.oid = p.pronamespace`
  + ` WHERE NOT t.tgisinternal AND n.nspname IN (${inList(TRIGGER_SCHEMAS)})`
  + ` AND pn.nspname NOT IN (${inList(PLATFORM_FUNCTION_SCHEMAS)}) AND pn.nspname !~ '^pg_'`;

export function parseTriggers(raw) {
  return jsonRows(raw, 'extras_triggers_unreadable').map(row => {
    if (!text(row?.schema) || !text(row?.table) || !text(row?.name) || !/^CREATE (?:CONSTRAINT )?TRIGGER /.test(row?.def || '')) fail('extras_triggers_unreadable');
    return { schema: row.schema, table: row.table, name: row.name, def: row.def };
  });
}

/** Drop a same-named trigger first (a re-copy), then create it exactly as the source defines it. */
export const triggerSql = trigger => tolerantSql('trigger', `DROP TRIGGER IF EXISTS ${quoteIdent(trigger.name)} ON ${qualified(trigger.schema, trigger.table)}; ${trigger.def};`);

// ---------------------------------------------------------------- policies

/** CREATE POLICY text built by the source server from pg_policies. */
export const POLICIES_SQL = `/* pb:extras:policies */ SELECT coalesce(json_agg(json_build_object('schema', schemaname, 'table', tablename, 'name', policyname,`
  + ` 'sql', format('CREATE POLICY %I ON %I.%I AS %s FOR %s TO %s%s%s', policyname, schemaname, tablename, permissive, cmd,`
  + ` coalesce((SELECT string_agg(CASE WHEN r = 'public' THEN 'PUBLIC' ELSE quote_ident(r) END, ', ') FROM unnest(roles) AS r), 'PUBLIC'),`
  + ` CASE WHEN qual IS NULL THEN '' ELSE ' USING (' || qual || ')' END,`
  + ` CASE WHEN with_check IS NULL THEN '' ELSE ' WITH CHECK (' || with_check || ')' END)) ORDER BY schemaname, tablename, policyname), '[]')::text`
  + ` FROM pg_policies WHERE schemaname IN (${inList(POLICY_SCHEMAS)})`;

export function parsePolicies(raw) {
  return jsonRows(raw, 'extras_policies_unreadable').map(row => {
    if (!text(row?.schema) || !text(row?.table) || !text(row?.name) || !/^CREATE POLICY /.test(row?.sql || '')) fail('extras_policies_unreadable');
    return { schema: row.schema, table: row.table, name: row.name, sql: row.sql };
  });
}

/**
 * The destination ends with exactly the source's policies on these tables: a stale permissive policy left from an earlier
 * setup must not stay behind and widen access. Supabase ships none on storage or realtime tables.
 */
export const dropPoliciesSql = () => tolerantSql('policy',
  `FOR r IN SELECT schemaname, tablename, policyname FROM pg_policies WHERE schemaname IN (${inList(POLICY_SCHEMAS)}) LOOP `
  + `EXECUTE format('DROP POLICY %I ON %I.%I', r.policyname, r.schemaname, r.tablename); END LOOP;`, { declare: 'r record;' });
export const policySql = policy => tolerantSql('policy', `${safeBody(policy.sql)};`);

// ---------------------------------------------------------------- cron

export const CRON_PRESENT_SQL = `/* pb:extras:cron-present */ SELECT (to_regclass('cron.job') IS NOT NULL)::text`;
/**
 * Jobs of this database. `expr` is the scheduling call, built by the source server with %L (named jobs upsert by name); `pause`
 * re-pauses a job that was inactive; `key` is a hash, never the command. A job always runs as the restoring role: Supabase's
 * pg_cron refuses a username for a non-superuser even when it is the same one, and its row security only shows the role's own jobs.
 */
export const CRON_JOBS_SQL = `/* pb:extras:cron */ SELECT coalesce(json_agg(json_build_object('key', md5(coalesce(jobname, '') || '|' || schedule || '|' || command),`
  + ` 'expr', CASE WHEN jobname IS NULL THEN format('cron.schedule(%L, %L)', schedule, command) ELSE format('cron.schedule(%L, %L, %L)', jobname, schedule, command) END,`
  + ` 'pause', CASE WHEN active OR jobname IS NULL THEN NULL ELSE format('cron.alter_job((SELECT jobid FROM cron.job WHERE jobname = %L), active := false)', jobname) END)`
  + ` ORDER BY jobid), '[]')::text FROM cron.job WHERE database = current_database()::text`;
/** Same keys on the destination, for db_verify. */
/**
 * Plain query: Postgres resolves cron.job when it parses, so a guard inside the same statement cannot protect it.
 * Run it only after CRON_PRESENT_SQL said 'true'.
 */
export const CRON_KEYS_SQL = `/* pb:extras:cron-keys */ SELECT coalesce(json_agg(md5(coalesce(jobname, '') || '|' || schedule || '|' || command) ORDER BY jobid), '[]')::text`
  + ` FROM cron.job WHERE database = current_database()::text`;

export function parseCronJobs(raw) {
  return jsonRows(raw, 'extras_cron_unreadable').map(row => {
    if (!/^[0-9a-f]{32}$/.test(row?.key || '') || !/^cron\.schedule\(/.test(row?.expr || '')
      || (row.pause !== null && row.pause !== undefined && !/^cron\.alter_job\(/.test(row.pause))) fail('extras_cron_unreadable');
    return { key: row.key, expr: row.expr, pause: row.pause || null };
  });
}
export const cronEnableSql = () => tolerantSql('cron', 'CREATE EXTENSION IF NOT EXISTS pg_cron;');
/** The destination's own jobs go first so it ends with exactly the source's. */
export const cronClearSql = () => tolerantSql('cron', `IF to_regclass('cron.job') IS NOT NULL THEN PERFORM cron.unschedule(jobid) FROM cron.job WHERE database = current_database()::text; END IF;`);
export const cronJobSql = job => tolerantSql('cron', `PERFORM ${safeBody(job.expr)};${job.pause ? ` PERFORM ${safeBody(job.pause)};` : ''}`);

// ---------------------------------------------------------------- migration history

export const MIGRATIONS_PRESENT_SQL = `/* pb:extras:migrations-present */ SELECT (to_regclass('supabase_migrations.schema_migrations') IS NOT NULL)::text`;
export const MIGRATIONS_COLUMNS_SQL = `/* pb:extras:migrations-columns */ SELECT coalesce(json_agg(attname ORDER BY attnum), '[]')::text FROM pg_attribute`
  + ` WHERE attrelid = to_regclass('supabase_migrations.schema_migrations') AND attnum > 0 AND NOT attisdropped AND attname IN ('version', 'name', 'statements')`;
/** Plain query (see CRON_KEYS_SQL): run it only after MIGRATIONS_PRESENT_SQL said 'true'. */
export const MIGRATIONS_COUNT_SQL = `/* pb:extras:migrations-count */ SELECT count(*)::text FROM supabase_migrations.schema_migrations`;
const MIGRATION_COLUMN_ORDER = Object.freeze(['version', 'name', 'statements']);
export const migrationColumns = raw => {
  const names = jsonRows(raw, 'extras_migrations_unreadable');
  if (names.some(name => !MIGRATION_COLUMN_ORDER.includes(name)) || !names.includes('version')) fail('extras_migrations_unreadable');
  return MIGRATION_COLUMN_ORDER.filter(name => names.includes(name));
};
const columnList = columns => columns.map(quoteIdent).join(', ');
export const migrationsCopyOutSql = columns => `COPY (SELECT ${columnList(columns)} FROM supabase_migrations.schema_migrations ORDER BY version) TO STDOUT`;
/** The history is replaced as a whole, so the destination's tool sees the same record the source's did. */
export const migrationsHead = columns => [
  'CREATE SCHEMA IF NOT EXISTS supabase_migrations;',
  'CREATE TABLE IF NOT EXISTS supabase_migrations.schema_migrations (version text NOT NULL PRIMARY KEY, statements text[], name text);',
  'DELETE FROM supabase_migrations.schema_migrations;',
  `COPY supabase_migrations.schema_migrations (${columnList(columns)}) FROM stdin;`,
].join('\n');

// ---------------------------------------------------------------- the section

/**
 * The restore SQL for everything captured, as an ordered list of text blocks (migration rows are appended separately because
 * they stream from a file). `capture` is what captureExtras returned.
 */
export function extrasSectionBlocks(capture) {
  const blocks = [];
  // Always: the destination ends with exactly the source's policies and cron jobs, even when the source has none.
  blocks.push(dropPoliciesSql());
  for (const policy of capture.policies) blocks.push(policySql(policy));
  blocks.push(cronClearSql());
  if (capture.cron.length) blocks.push(cronEnableSql());
  for (const job of capture.cron) blocks.push(cronJobSql(job));
  for (const trigger of capture.triggers) blocks.push(triggerSql(trigger));
  return blocks;
}

/** What db_verify compares: names and hashes only. */
export const inventoryOf = capture => ({
  triggers: capture.triggers.map(t => `${t.schema}.${t.table}.${t.name}`),
  policies: capture.policies.map(p => `${p.schema}.${p.table}.${p.name}`),
  cron: capture.cron.map(j => j.key),
  migrations: capture.migrations.rows,
});

/** Public counts for the run record: how many of each were found. Never names, commands or rows. */
export const countsOf = capture => ({
  triggers: capture.triggers.length, policies: capture.policies.length, cronJobs: capture.cron.length, migrations: capture.migrations.rows,
});

/** True when the source holds nothing of any kind, so no section is needed beyond the clear-down. */
export const isEmptyCapture = capture => !capture.triggers.length && !capture.policies.length && !capture.cron.length && !capture.migrations.present;

/**
 * Read everything from the source. `value(sql)` returns the single trimmed value psql printed (an empty answer means none);
 * `copyOut(sql, path)` streams a COPY ... TO STDOUT into a local file. Both are read-only on the source.
 */
export async function captureExtras({ value, copyOut, migrationsPath }) {
  const triggers = parseTriggers(await value(TRIGGERS_SQL));
  const policies = parsePolicies(await value(POLICIES_SQL));
  const cronPresent = (await value(CRON_PRESENT_SQL)) === 'true';
  const cron = cronPresent ? parseCronJobs(await value(CRON_JOBS_SQL)) : [];
  const migrationsPresent = (await value(MIGRATIONS_PRESENT_SQL)) === 'true';
  const migrations = { present: false, rows: 0, columns: [], path: null };
  if (migrationsPresent) {
    const columns = migrationColumns(await value(MIGRATIONS_COLUMNS_SQL));
    const rows = Number.parseInt(await value(MIGRATIONS_COUNT_SQL), 10);
    if (!Number.isSafeInteger(rows) || rows < 0) fail('extras_migrations_unreadable');
    await copyOut(migrationsCopyOutSql(columns), migrationsPath);
    Object.assign(migrations, { present: true, rows, columns, path: migrationsPath });
  }
  return { triggers, policies, cron, migrations };
}

/**
 * The destination's side of the same inventory, in the same shape as inventoryOf. `value` is read-only on the destination.
 * Triggers and policies use the capture queries and keep only their names.
 */
export async function destinationInventory({ value }) {
  const triggers = parseTriggers(await value(TRIGGERS_SQL)).map(t => `${t.schema}.${t.table}.${t.name}`);
  const policies = parsePolicies(await value(POLICIES_SQL)).map(p => `${p.schema}.${p.table}.${p.name}`);
  // Each relation is named in SQL only after a separate presence query found it (a same-statement guard fails at parse time).
  const cronPresent = (await value(CRON_PRESENT_SQL)) === 'true';
  const cron = cronPresent ? jsonRows(await value(CRON_KEYS_SQL), 'extras_cron_unreadable') : [];
  const migrationsPresent = (await value(MIGRATIONS_PRESENT_SQL)) === 'true';
  const rows = migrationsPresent ? Number.parseInt(await value(MIGRATIONS_COUNT_SQL), 10) : 0;
  if (cron.some(key => !/^[0-9a-f]{32}$/.test(key)) || !Number.isSafeInteger(rows)) fail('extras_cron_unreadable');
  return { triggers, policies, cron, migrations: rows };
}

const missingFrom = (wanted, have) => { const set = new Set(have); return wanted.filter(key => !set.has(key)).length; };

/** Source items the destination lacks, per kind. All zero means everything arrived. (The destination may hold more: that is not a loss.) */
export function compareExtras(source, destination) {
  const missing = {
    triggers: missingFrom(source.triggers, destination.triggers),
    policies: missingFrom(source.policies, destination.policies),
    cron: missingFrom(source.cron, destination.cron),
    migrations: Math.max(0, source.migrations - destination.migrations),
  };
  return { missing: missing.triggers + missing.policies + missing.cron + missing.migrations, ...missing };
}
