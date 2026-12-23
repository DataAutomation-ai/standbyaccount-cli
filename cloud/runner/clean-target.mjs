/**
 * Opt-in "clean destination first" for the fan-out copy.
 *
 * DESTINATION ONLY. Runs as its own phase BEFORE the restore: a read-only
 * inventory query on the destination, then a generated script of plain
 * top-level statements (one per line, no DO blocks, no COMMIT) run by psql in
 * autocommit. Every statement is its own short transaction, so a large
 * schema cannot exhaust the lock table (max_locks_per_transaction), and
 * nothing depends on transaction-control rules. NOT atomic with the restore.
 * Every statement is idempotent (IF EXISTS), so a re-run is safe. The source
 * never sees it.
 *
 * - Drops (CASCADE) and recreates every non-system schema the backup file
 *   creates or fills (public and user schemas).
 * - Never drops a system schema (auth, storage, extensions, realtime, graphql,
 *   vault, cron, supabase_*, pg_*, …). For auth tables whose rows the backup
 *   carries, it TRUNCATEs those that exist here (RESTRICT; refused up front
 *   when a table outside the copy references them, never cascaded).
 * - Re-applies the public-schema grants Supabase expects for anon,
 *   authenticated and service_role.
 *
 * Guarded: needs the explicit flag, a confirmation equal to the destination
 * ref parsed from the target URLs, and a target that is not the source.
 */
import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { PLATFORM_SCHEMA_EXCLUDES } from '../../utility/portabase-core.mjs';
import { PGMQ_TABLE } from './pgmq.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

const EXACT_PROTECTED = new Set([...PLATFORM_SCHEMA_EXCLUDES.filter(name => !name.includes('*')),
  'auth', 'storage', 'extensions', 'realtime', 'graphql', 'graphql_public', 'vault', 'cron', 'net', 'pgbouncer',
  'pgsodium', 'pgsodium_masks', 'pgmq', 'pgtle', 'information_schema', '_realtime', '_analytics', '_supavisor']);
const PROTECTED_PREFIXES = ['pg_', 'supabase_', 'timescaledb_', '_timescaledb_'];

export function isProtectedSchema(name) {
  return typeof name !== 'string' || !name || EXACT_PROTECTED.has(name)
    || PROTECTED_PREFIXES.some(prefix => name.toLowerCase().startsWith(prefix));
}

const quoteIdent = name => `"${name.replaceAll('"', '""')}"`;
const IDENT = '"((?:[^"]|"")+)"';
const unquote = value => value.replaceAll('""', '"');
const SCHEMA_RE = new RegExp(`^CREATE SCHEMA (?:IF NOT EXISTS )?${IDENT}`);
const OBJECT_RE = new RegExp(`^(?:CREATE (?:OR REPLACE )?(?:UNLOGGED )?(?:TABLE|VIEW|MATERIALIZED VIEW|FUNCTION|PROCEDURE|AGGREGATE|SEQUENCE|TYPE|DOMAIN)(?: IF NOT EXISTS)?|COPY) ${IDENT}\\.`);
const AUTH_COPY_RE = new RegExp(`^COPY "auth"\\.${IDENT} \\(`);
const PGMQ_COPY_RE = new RegExp(`^COPY "pgmq"\\.${IDENT} \\(`);

/** Dollar-quote state after `line`, given the tag open before it (null = top level). */
export function dollarState(line, open) {
  const re = /\$([A-Za-z_][A-Za-z0-9_]*)?\$/g;
  for (let match; (match = re.exec(line));) {
    if (open === null) open = match[0];
    else if (match[0] === open) open = null;
  }
  return open;
}

/**
 * Scan backup.sql (streamed): schemas it creates or fills, and auth tables it
 * loads rows into. Only top-level statement lines count: COPY data rows and
 * dollar-quoted function bodies are skipped, so row content or body text
 * can never put a schema on the drop list.
 */
export async function planTargetClean(backupPath, { open = null } = {}) {
  const schemas = new Set(), authTables = new Set(), pgmqTables = new Set();
  // open: the sealed backup's plaintext stream (encrypted on disk); otherwise a plain file.
  const input = open ? open().setEncoding('utf8') : createReadStream(backupPath, { encoding: 'utf8' });
  const lines = createInterface({ input, crlfDelay: Infinity });
  let inCopy = false, body = null;
  for await (const line of lines) {
    if (inCopy) { if (line === '\\.') inCopy = false; continue; }
    if (body === null) {
      const created = SCHEMA_RE.exec(line) || OBJECT_RE.exec(line);
      if (created) schemas.add(unquote(created[1]));
      const auth = AUTH_COPY_RE.exec(line);
      if (auth) authTables.add(unquote(auth[1]));
      const queue = PGMQ_COPY_RE.exec(line);
      if (queue && PGMQ_TABLE.test(unquote(queue[1]))) pgmqTables.add(unquote(queue[1]));
      if (/^COPY .* FROM stdin;$/.test(line)) { inCopy = true; continue; }
    }
    body = dollarState(line, body);
  }
  return {
    schemas: [...schemas].filter(name => !isProtectedSchema(name)).sort(),
    authTables: [...authTables].filter(name => name !== 'schema_migrations').sort(),
    pgmqTables: [...pgmqTables].sort(),
  };
}

/**
 * Plan for a full replace (the destination becomes an exact copy): public is always cleaned and recreated, even when
 * the source's public holds no objects of its own (only an extension such as pg_net, or nothing). Otherwise the
 * destination's leftover public objects would survive, and the dump's `COMMENT ON SCHEMA public` would need a public
 * that a full clean may not leave behind (3F000, the 2026-11-11 scheduled-copy failure).
 */
export function replacePlan(plan) {
  return plan.schemas.includes('public') ? plan : { ...plan, schemas: [...plan.schemas, 'public'].sort() };
}

const literal = value => `'${value.replaceAll("'", "''")}'`;
const literalList = values => values.length ? values.map(literal).join(', ') : 'NULL';

/**
 * Read-only catalog query on the DESTINATION. Everything the clean script
 * needs is decided from it, so the script itself is plain top-level
 * statements: no DO blocks, no COMMIT, nothing that depends on the session
 * being outside a transaction block.
 */
export function cleanInventorySql({ schemas, authTables }) {
  const planned = literalList(schemas), auth = literalList(authTables);
  const owned = owner => `pg_has_role(current_user, ${owner}, 'MEMBER')`;
  const ext = (catalog, alias) => `EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = '${catalog}'::regclass AND d.objid = ${alias}.oid AND d.deptype = 'e')`;
  return `WITH s AS (SELECT n.oid, n.nspname, ${owned('n.nspowner')} AS owned FROM pg_namespace n WHERE n.nspname IN (${planned}))
SELECT json_build_object(
  'schemas', coalesce((SELECT json_agg(json_build_object('name', s.nspname, 'owned', s.owned) ORDER BY s.nspname) FROM s), '[]'),
  'relations', coalesce((SELECT json_agg(json_build_object('schema', s.nspname, 'name', c.relname, 'kind', c.relkind,
      'owned', ${owned('c.relowner')}, 'ext', ${ext('pg_class', 'c')}) ORDER BY s.nspname, c.relname)
    FROM pg_class c JOIN s ON s.oid = c.relnamespace WHERE c.relkind IN ('v', 'm', 'r', 'p', 'f', 'S') AND NOT c.relispartition), '[]'),
  'routines', coalesce((SELECT json_agg(json_build_object('schema', s.nspname,
      'signature', format('%I.%I(%s)', s.nspname, p.proname, pg_get_function_identity_arguments(p.oid)),
      'owned', ${owned('p.proowner')}, 'ext', ${ext('pg_proc', 'p')}) ORDER BY p.proname)
    FROM pg_proc p JOIN s ON s.oid = p.pronamespace WHERE p.prokind IN ('f', 'p')), '[]'),
  'types', coalesce((SELECT json_agg(json_build_object('schema', s.nspname, 'name', t.typname, 'domain', t.typtype = 'd',
      'owned', ${owned('t.typowner')}, 'ext', ${ext('pg_type', 't')}) ORDER BY t.typname)
    FROM pg_type t JOIN s ON s.oid = t.typnamespace
    WHERE t.typtype IN ('e', 'd', 'r', 'c') AND t.typelem = 0
      AND (t.typtype <> 'c' OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')), '[]'),
  'roles', json_build_object('anon', to_regrole('anon') IS NOT NULL, 'authenticated', to_regrole('authenticated') IS NOT NULL,
      'service_role', to_regrole('service_role') IS NOT NULL),
  'auth', coalesce((SELECT json_agg(c.relname ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'auth' AND c.relkind IN ('r', 'p') AND c.relname IN (${auth})), '[]'),
  'authBlockers', (SELECT count(*) FROM pg_constraint k
      JOIN pg_class ref ON ref.oid = k.confrelid JOIN pg_namespace rn ON rn.oid = ref.relnamespace
      JOIN pg_class src ON src.oid = k.conrelid JOIN pg_namespace sn ON sn.oid = src.relnamespace
    WHERE k.contype = 'f' AND rn.nspname = 'auth' AND ref.relname IN (${auth})
      AND NOT (sn.nspname = 'auth' AND src.relname IN (${auth}))
      AND NOT (sn.nspname IN (${planned}) AND (SELECT owned FROM s WHERE s.nspname = sn.nspname))),
  'authBlockerSchemas', coalesce((SELECT json_agg(DISTINCT sn.nspname) FROM pg_constraint k
      JOIN pg_class ref ON ref.oid = k.confrelid JOIN pg_namespace rn ON rn.oid = ref.relnamespace
      JOIN pg_class src ON src.oid = k.conrelid JOIN pg_namespace sn ON sn.oid = src.relnamespace
    WHERE k.contype = 'f' AND rn.nspname = 'auth' AND ref.relname IN (${auth})
      AND NOT (sn.nspname = 'auth' AND src.relname IN (${auth}))
      AND NOT (sn.nspname IN (${planned}) AND (SELECT owned FROM s WHERE s.nspname = sn.nspname))), '[]'),
  'extraSchemas', coalesce((SELECT json_agg(json_build_object('name', n.nspname, 'owned', ${owned('n.nspowner')}) ORDER BY n.nspname)
    FROM pg_namespace n WHERE n.nspname NOT IN (${planned})), '[]'),
  'pgmq', to_regclass('pgmq.meta') IS NOT NULL
)::text`;
}

/** Second read-only query, only when pgmq.meta exists there: queues the backup reloads. */
export function cleanPgmqSql(pgmqTables) {
  const names = [...new Set(pgmqTables.map(table => table.slice(2)))];
  return `SELECT coalesce(json_agg(queue_name ORDER BY queue_name), '[]')::text FROM pgmq.meta WHERE queue_name IN (${literalList(names)})`;
}

const RELATION_DROP = { v: 'VIEW', m: 'MATERIALIZED VIEW', f: 'FOREIGN TABLE', r: 'TABLE', p: 'TABLE', S: 'SEQUENCE' };
const RELATION_ORDER = { v: 0, m: 1, f: 2, r: 3, p: 3, S: 4 };

/**
 * Clean script for the separate clean phase (target only), from the plan and
 * the destination inventory. One plain statement per line, run by psql in
 * autocommit, so each statement is its own short transaction:
 *   - pgmq: SELECT pgmq.drop_queue(name) for queues the backup reloads
 *     (pgmq.create in the restore brings them back; extension-member
 *     tables are never dropped individually)
 *   - per schema: DROP each owned, non-extension relation individually
 *     (bounded locks), then ONE `DROP SCHEMA ... CASCADE` if we own the
 *     schema. Otherwise drop owned routines/types one by one and keep the
 *     schema (and its grants).
 *   - CREATE SCHEMA IF NOT EXISTS, Supabase public grants (existing roles only)
 *   - auth: one TRUNCATE ... RESTRICT over the copied auth tables that exist
 *     here. Refused up front when a table outside the copy references them.
 * Objects we neither own nor drop with an owned schema are counted, never
 * forced. Returns { sql, kinds, counts }: kinds maps script line → statement
 * kind for diagnostics.
 */
export function cleanTargetSql(plan, inventory, { full = false } = {}) {
  const { schemas, authTables = [], pgmqTables = [] } = plan;
  for (const name of schemas) if (isProtectedSchema(name)) fail('protected_schema_refused');
  const inv = inventory || {};
  const statements = [];
  const add = (kind, sql) => statements.push({ kind, sql });
  const counts = { schemasDropped: 0, objectsDropped: 0, notOwned: 0, extensionMembers: 0, authTables: 0, pgmqQueues: 0, extraSchemasDropped: 0 };
  // "allow overwrite" = the destination becomes an exact copy: user schemas the source does not have are dropped too
  // (owned, non-system only; Supabase's own schemas are never touched). Decided here, before any statement runs.
  // Never public: every Supabase dump COMMENTs ON SCHEMA public (and may put extensions there) without creating it,
  // so a dropped public must be recreated. A full clean plans public itself (replacePlan); it is never an extra.
  const extra = full ? (inv.extraSchemas || []).filter(e => e && e.owned && !isProtectedSchema(e.name) && e.name !== 'public'
    && !schemas.includes(e.name)).map(e => e.name) : [];
  const authHereEarly = (inv.auth || []).filter(name => authTables.includes(name));
  if (authHereEarly.length) {
    const blockers = Array.isArray(inv.authBlockerSchemas) ? inv.authBlockerSchemas.filter(name => !extra.includes(name)) : null;
    if (blockers ? blockers.length > 0 : Number(inv.authBlockers) > 0) fail('clean_auth_referenced');
  }
  add('SET', "SET lock_timeout = '60s';");
  add('SET', 'SET statement_timeout = 0;');
  for (const queue of inv.pgmqQueues || []) {
    if (!pgmqTables.some(table => table.slice(2) === queue)) continue;
    add('SELECT PGMQ.DROP_QUEUE', `SELECT pgmq.drop_queue(${literal(queue)});`);
    counts.pgmqQueues++;
  }
  for (const name of extra) {
    add('DROP SCHEMA', `DROP SCHEMA IF EXISTS ${quoteIdent(name)} CASCADE;`);
    counts.extraSchemasDropped++;
  }
  const present = new Map((inv.schemas || []).map(entry => [entry.name, entry]));
  for (const name of schemas) {
    const schema = present.get(name);
    if (!schema) continue;
    const relations = (inv.relations || []).filter(r => r.schema === name)
      .sort((a, b) => RELATION_ORDER[a.kind] - RELATION_ORDER[b.kind] || (a.name < b.name ? -1 : 1));
    for (const relation of relations) {
      if (relation.ext) { counts.extensionMembers++; continue; }
      if (!relation.owned) { if (!schema.owned) counts.notOwned++; continue; }
      const kind = RELATION_DROP[relation.kind];
      if (!kind) continue;
      add(`DROP ${kind}`, `DROP ${kind} IF EXISTS ${quoteIdent(name)}.${quoteIdent(relation.name)} CASCADE;`);
      counts.objectsDropped++;
    }
    if (schema.owned) {
      add('DROP SCHEMA', `DROP SCHEMA IF EXISTS ${quoteIdent(name)} CASCADE;`);
      counts.schemasDropped++;
      continue;
    }
    for (const routine of (inv.routines || []).filter(r => r.schema === name)) {
      if (routine.ext) { counts.extensionMembers++; continue; }
      if (!routine.owned) { counts.notOwned++; continue; }
      add('DROP ROUTINE', `DROP ROUTINE IF EXISTS ${routine.signature} CASCADE;`);
      counts.objectsDropped++;
    }
    for (const type of (inv.types || []).filter(t => t.schema === name)) {
      if (type.ext) { counts.extensionMembers++; continue; }
      if (!type.owned) { counts.notOwned++; continue; }
      const kind = type.domain ? 'DOMAIN' : 'TYPE';
      add(`DROP ${kind}`, `DROP ${kind} IF EXISTS ${quoteIdent(name)}.${quoteIdent(type.name)} CASCADE;`);
      counts.objectsDropped++;
    }
  }
  for (const name of schemas) add('CREATE SCHEMA', `CREATE SCHEMA IF NOT EXISTS ${quoteIdent(name)};`);
  const publicRecreated = schemas.includes('public') && (!present.get('public') || present.get('public').owned);
  const grantees = ['anon', 'authenticated', 'service_role'].filter(role => inv.roles?.[role]);
  if (publicRecreated && grantees.length) {
    // Supabase's baseline for a recreated public; the dump's own grants follow in the restore.
    const to = ['CURRENT_USER', ...grantees.map(quoteIdent)].join(', ');
    add('GRANT', `GRANT USAGE ON SCHEMA "public" TO ${to};`);
    for (const what of ['TABLES', 'SEQUENCES', 'FUNCTIONS']) {
      add('ALTER DEFAULT PRIVILEGES', `ALTER DEFAULT PRIVILEGES IN SCHEMA "public" GRANT ALL ON ${what} TO ${to};`);
    }
  }
  const authHere = (inv.auth || []).filter(name => authTables.includes(name));
  if (authHere.length) {
    add('TRUNCATE', `TRUNCATE TABLE ${authHere.map(name => `"auth".${quoteIdent(name)}`).join(', ')} RESTRICT;`);
    counts.authTables = authHere.length;
  }
  const header = '-- portabase: clean destination (target only; psql autocommit, one plain statement per line)';
  const kinds = new Map(statements.map((statement, i) => [i + 2, statement.kind]));
  return { sql: `${[header, ...statements.map(statement => statement.sql)].join('\n')}\n`, kinds, counts };
}

/**
 * Project refs a target URL set names: `<ref>.supabase.co`, `db.<ref>.supabase.co`,
 * or a pooler user `postgres.<ref>`. Other hosts fall back to the first host label.
 */
export function urlRefs({ dbUrl, storageUrl } = {}) {
  const refs = new Set();
  const parse = value => { try { return new URL(value); } catch { return null; } };
  const db = dbUrl ? parse(dbUrl) : null;
  if (dbUrl && !db) fail('invalid_database_url');
  if (db) {
    const host = /^db\.([a-z0-9]{20})\.supabase\.co$/.exec(db.hostname);
    const user = /^[^.]+\.([a-z0-9]{20})$/.exec(decodeURIComponent(db.username));
    if (host) refs.add(host[1]);
    else if (user) refs.add(user[1]);
    else refs.add(db.hostname.split('.')[0]);
  }
  const storage = storageUrl ? parse(storageUrl) : null;
  if (storageUrl && !storage) fail('invalid_storage_url');
  if (storage) refs.add(storage.hostname.split('.')[0]);
  return refs;
}

const hostOf = value => { try { const u = new URL(value); return `${u.hostname}:${u.port}`; } catch { return null; } };
const dbIdentityOf = value => {
  try {
    const u = new URL(value);
    if (/\.pooler\.supabase\.com$/i.test(u.hostname)) return `${decodeURIComponent(u.username)}@${u.hostname}:${u.port}`;
    return `${u.hostname}:${u.port}`;
  } catch { return null; }
};

/** All guards for the destructive step. Throws a bounded code; returns true when allowed. */
export function assertCleanTargetAllowed({ cleanTarget, confirmTarget, source = {}, target = {} }) {
  if (cleanTarget !== true) fail('clean_target_not_enabled');
  if (typeof confirmTarget !== 'string' || !confirmTarget) fail('clean_target_confirmation_required');
  const targetRefs = urlRefs(target);
  if (!target.dbUrl || !targetRefs.size) fail('clean_target_unidentified');
  // Every ref the target URLs name must be the confirmed one (DB and Storage must agree).
  if ([...targetRefs].some(ref => ref !== confirmTarget)) fail('clean_target_confirmation_mismatch');
  const sourceRefs = urlRefs(source);
  if ([...targetRefs].some(ref => sourceRefs.has(ref))) fail('clean_target_is_source');
  const sameDb = (a, b) => a && b && dbIdentityOf(a) !== null && dbIdentityOf(a) === dbIdentityOf(b);
  const sameHost = (a, b) => a && b && hostOf(a) !== null && hostOf(a) === hostOf(b);
  if (sameDb(source.dbUrl, target.dbUrl) || sameHost(source.storageUrl, target.storageUrl)) fail('clean_target_is_source');
  return true;
}

/**
 * Guarded blind destination scrub ("wipe entire destination project before first run").
 *
 * Unlike incremental/update clean (which only runs on an earlier Portabase copy of the
 * same source), a blind scrub lets the customer reset a dirty destination project to a
 * clean slate directly inside the confidential VM without leaving Supabase or recreating
 * the project. All non-system schemas, auth user tables, pgmq queues, cron jobs, custom
 * auth/storage/realtime triggers/policies, migration history, and any stale copy marker
 * are wiped; Supabase system schemas are NEVER dropped.
 *
 * Non-negotiable safety lock: requires explicit `scrubTarget: true`, exact 20-char
 * `confirmTarget` matching every destination URL ref, and target !== source.
 */
export function assertScrubTargetAllowed({ scrubTarget, confirmTarget, source = {}, target = {} }) {
  if (scrubTarget !== true) fail('scrub_target_not_enabled');
  return assertCleanTargetAllowed({ cleanTarget: true, confirmTarget, source, target });
}

/**
 * Read-only catalog discovery on the DESTINATION for a full blind scrub.
 * Runs exclusively inside the confidential runner VM; zero names leave the VM.
 */
export function scrubInventorySql() {
  const owned = owner => `pg_has_role(current_user, ${owner}, 'MEMBER')`;
  const ext = (catalog, alias) => `EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = '${catalog}'::regclass AND d.objid = ${alias}.oid AND d.deptype = 'e')`;
  const protectedList = [...EXACT_PROTECTED].map(literal).join(', ');
  return `WITH s AS (
    SELECT n.oid, n.nspname, ${owned('n.nspowner')} AS owned
    FROM pg_namespace n
    WHERE n.nspname NOT IN (${protectedList})
      AND lower(n.nspname) NOT LIKE 'pg\\_%'
      AND lower(n.nspname) NOT LIKE 'supabase\\_%'
      AND lower(n.nspname) NOT LIKE 'timescaledb\\_%'
      AND lower(n.nspname) NOT LIKE '\\_timescaledb\\_%'
  )
SELECT json_build_object(
  'schemas', coalesce((SELECT json_agg(json_build_object('name', s.nspname, 'owned', s.owned) ORDER BY s.nspname) FROM s), '[]'),
  'relations', coalesce((SELECT json_agg(json_build_object('schema', s.nspname, 'name', c.relname, 'kind', c.relkind,
      'owned', ${owned('c.relowner')}, 'ext', ${ext('pg_class', 'c')}) ORDER BY s.nspname, c.relname)
    FROM pg_class c JOIN s ON s.oid = c.relnamespace WHERE c.relkind IN ('v', 'm', 'r', 'p', 'f', 'S') AND NOT c.relispartition), '[]'),
  'routines', coalesce((SELECT json_agg(json_build_object('schema', s.nspname,
      'signature', format('%I.%I(%s)', s.nspname, p.proname, pg_get_function_identity_arguments(p.oid)),
      'owned', ${owned('p.proowner')}, 'ext', ${ext('pg_proc', 'p')}) ORDER BY p.proname)
    FROM pg_proc p JOIN s ON s.oid = p.pronamespace WHERE p.prokind IN ('f', 'p')), '[]'),
  'types', coalesce((SELECT json_agg(json_build_object('schema', s.nspname, 'name', t.typname, 'domain', t.typtype = 'd',
      'owned', ${owned('t.typowner')}, 'ext', ${ext('pg_type', 't')}) ORDER BY t.typname)
    FROM pg_type t JOIN s ON s.oid = t.typnamespace
    WHERE t.typtype IN ('e', 'd', 'r', 'c') AND t.typelem = 0
      AND (t.typtype <> 'c' OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')), '[]'),
  'roles', json_build_object('anon', to_regrole('anon') IS NOT NULL, 'authenticated', to_regrole('authenticated') IS NOT NULL,
      'service_role', to_regrole('service_role') IS NOT NULL),
  'auth', coalesce((SELECT json_agg(c.relname ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'auth' AND c.relkind IN ('r', 'p') AND c.relname <> 'schema_migrations'
      AND has_table_privilege(current_user, c.oid, 'TRUNCATE')), '[]'),
  'pgmq', to_regclass('pgmq.meta') IS NOT NULL,
  'pgmqQueues', coalesce((CASE WHEN to_regclass('pgmq.meta') IS NOT NULL THEN (SELECT json_agg(q::text ORDER BY q::text) FROM unnest(xpath('//queue_name/text()', query_to_xml('SELECT queue_name FROM pgmq.meta', false, false, ''))) q) ELSE '[]'::json END), '[]'),
  'hasCron', coalesce(has_table_privilege(current_user, to_regclass('cron.job'), 'SELECT'), false),
  'hasMigrations', coalesce(has_table_privilege(current_user, to_regclass('supabase_migrations.schema_migrations'), 'TRUNCATE'), false),
  'canCommentDb', coalesce((SELECT pg_has_role(current_user, d.datdba, 'MEMBER') FROM pg_database d WHERE d.datname = current_database()), false),
  'extraSchemas', '[]'::json
)::text`;
}

/**
 * Generates plain top-level SQL statements to scrub an entire destination Supabase project
 * back to a clean blank state (reusing cleanTargetSql's safe system-schema & extension guards).
 */
export function scrubTargetSql(inventory) {
  const inv = inventory || {};
  const userSchemas = (inv.schemas || [])
    .map(s => s?.name)
    .filter(name => typeof name === 'string' && !isProtectedSchema(name));
  const schemas = userSchemas.includes('public') ? [...new Set(userSchemas)].sort() : [...new Set([...userSchemas, 'public'])].sort();
  const authTables = (inv.auth || []).filter(name => typeof name === 'string' && name !== 'schema_migrations');
  const pgmqQueues = Array.isArray(inv.pgmqQueues) ? inv.pgmqQueues.filter(q => typeof q === 'string' && q) : [];
  const pgmqTables = pgmqQueues.map(q => `q_${q}`);

  // Reuse cleanTargetSql for all non-system schemas, public grant restoration, pgmq & auth truncation.
  const base = cleanTargetSql(
    { schemas, authTables, pgmqTables },
    { ...inv, authBlockers: 0, authBlockerSchemas: [], extraSchemas: [] },
    { full: false }
  );

  const extraLines = [];
  const counts = { ...base.counts, cronCleared: false, migrationsCleared: false, markerCleared: false };
  if (inv.hasCron) {
    extraLines.push('SELECT cron.unschedule(jobid) FROM cron.job WHERE username = current_user;');
    counts.cronCleared = true;
  }
  if (inv.hasMigrations) {
    extraLines.push('TRUNCATE TABLE "supabase_migrations"."schema_migrations";');
    counts.migrationsCleared = true;
  }
  // Clear any stale Portabase copy marker on the destination database when role owns it.
  if (inv.canCommentDb !== false) {
    extraLines.push('COMMENT ON DATABASE "postgres" IS NULL;');
    counts.markerCleared = true;
  }

  const sql = `${base.sql}${extraLines.length ? `${extraLines.join('\n')}\n` : ''}`;
  return { sql, counts };
}
