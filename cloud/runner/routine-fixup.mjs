/**
 * Post-restore routine fix-up (phase `routine_fixup`: after restore, before
 * db_verify). Fixes two differences a plain `psql --file` restore of the dump
 * leaves behind:
 *
 * 1. CR in routine bodies. psql strips a trailing \r from every line it reads
 *    from a file, so a routine whose pg_proc.prosrc contains CR (CRLF line
 *    endings) is restored with LF only. The SOURCE (read-only) supplies
 *    pg_get_functiondef() of each such routine as base64; the TARGET executes
 *    it through `psql --command` (never psql's line reader) as
 *    `DO … EXECUTE convert_from(decode(<b64>,'base64'),'UTF8')`. Only
 *    routines present on the target whose body hash differs are re-applied,
 *    so excluded/pruned routines are never created. CREATE OR REPLACE keeps
 *    the routine's oid, owner and ACL.
 *
 * 2. EXECUTE grants widened by Supabase default privileges. Routines created
 *    during the restore get EXECUTE for anon / authenticated / service_role
 *    (grantor postgres), and pg_dump emits no REVOKE for them. Every such
 *    target grant the source routine lacks for that role is revoked. Grants
 *    are never added. Routines owned by platform admin roles are skipped.
 *
 * Scope: functions and procedures in application schemas (the db_verify
 * inventory scope: no pg_catalog, information_schema or platform schemas),
 * excluding extension members (pg_depend deptype 'e'). Routines are keyed by
 * `oid::regprocedure` with search_path=pg_catalog, i.e. schema-qualified.
 *
 * Bodies and definitions stay inside the runner: only counts are returned.
 */
import { PLATFORM_SCHEMA_EXCLUDES } from '../../utility/portabase-core.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Application schemas: the platform schema list plus pg_* and timescaledb internals. */
export const APP_SCHEMA_FILTER = `n.nspname NOT IN (${PLATFORM_SCHEMA_EXCLUDES.filter(name => !name.includes('*')).map(name => `'${name}'`).join(', ')})`
  + ` AND n.nspname !~ '^pg_' AND n.nspname !~ '^_?timescaledb_'`;

/** Roles Supabase default privileges grant EXECUTE to. */
export const API_ROLES = Object.freeze(['anon', 'authenticated', 'service_role']);
/** Platform-managed owners: their routines are left alone. */
export const PLATFORM_OWNERS = Object.freeze(['supabase_admin', 'supabase_storage_admin', 'supabase_auth_admin']);
/** The restoring role: only grants it made are revoked. */
export const RESTORE_GRANTOR = 'postgres';
/** Max base64 characters per --command argument (Linux caps one argv string at 128 KiB). */
export const DEF_CHUNK_CHARS = 64 * 1024;
/** REVOKE statements per --command. */
export const REVOKE_BATCH = 100;

const ROUTINE_FROM = `FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace`
  + ` WHERE p.prokind IN ('f', 'p') AND ${APP_SCHEMA_FILTER}`
  + ` AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')`;
const SIG = 'p.oid::regprocedure::text';

/** SOURCE, read-only: [signature, md5(prosrc), base64 UTF-8 functiondef] of every in-scope routine whose body has CR. */
export const CR_ROUTINES_SQL = `SELECT coalesce(json_agg(json_build_array(${SIG}, md5(p.prosrc),`
  + ` encode(convert_to(pg_get_functiondef(p.oid), 'UTF8'), 'base64')) ORDER BY ${SIG}), '[]')::text`
  + ` ${ROUTINE_FROM} AND strpos(p.prosrc, chr(13)) > 0`;

/** TARGET, read-only: [signature, md5(prosrc)] of every in-scope routine. */
export const BODY_HASHES_SQL = `SELECT coalesce(json_agg(json_build_array(${SIG}, md5(p.prosrc)) ORDER BY ${SIG}), '[]')::text ${ROUTINE_FROM}`;

/** Both sides, read-only: [signature, owner, [[api role, grantor], …]] of every in-scope routine (EXECUTE only). */
export const ROUTINE_ACL_SQL = `SELECT coalesce(json_agg(json_build_array(${SIG}, pg_get_userbyid(p.proowner),`
  + ` (SELECT coalesce(json_agg(json_build_array(r.rolname, pg_get_userbyid(a.grantor)) ORDER BY r.rolname, a.grantor), '[]')`
  + ` FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a JOIN pg_roles r ON r.oid = a.grantee`
  + ` WHERE a.privilege_type = 'EXECUTE' AND r.rolname IN (${API_ROLES.map(role => `'${role}'`).join(', ')})))`
  + ` ORDER BY ${SIG}), '[]')::text ${ROUTINE_FROM}`;

const quoteIdent = name => `"${String(name).replaceAll('"', '""')}"`;
const isString = value => typeof value === 'string';

/**
 * A server-rendered regprocedure is valid SQL by construction; still refuse
 * anything that is not quoted identifiers plus plain signature characters.
 */
export function assertSafeSignature(sig) {
  if (!isString(sig) || !sig.includes('(') || !/^[A-Za-z0-9_ .,()[\]]*$/.test(sig.replace(/"(?:[^"]|"")*"/g, ''))) fail('routine_signature_unsafe');
  return sig;
}

function parseRows(text, shape) {
  let rows;
  try { rows = JSON.parse(String(text).trim() || '[]'); } catch { fail('routine_fixup_unreadable'); }
  if (!Array.isArray(rows) || !rows.every(shape)) fail('routine_fixup_unreadable');
  return rows;
}
const crRow = row => Array.isArray(row) && row.length === 3 && row.every(isString);
const hashRow = row => Array.isArray(row) && row.length === 2 && row.every(isString);
const aclRow = row => Array.isArray(row) && row.length === 3 && isString(row[0]) && isString(row[1]) && Array.isArray(row[2])
  && row[2].every(grant => Array.isArray(grant) && grant.length === 2 && grant.every(isString));

/** CR routines whose target body differs (present on the target only): [{ sig, b64 }]. */
export function planCrRestores(sourceCrRows, targetHashRows) {
  const target = new Map(targetHashRows.map(([sig, hash]) => [sig, hash]));
  return sourceCrRows.filter(([sig, hash]) => target.has(sig) && target.get(sig) !== hash)
    .map(([sig, , b64]) => {
      const clean = b64.replace(/\s+/g, '');
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) fail('routine_fixup_unreadable');
      return { sig: assertSafeSignature(sig), b64: clean };
    });
}

/**
 * psql --command list that executes one routine definition. Small
 * definitions: one DO. Large ones are accumulated in a session setting in
 * argv-sized chunks first. Base64 cannot close a quoted literal.
 */
export function crRestoreCommands(b64, chunkChars = DEF_CHUNK_CHARS) {
  const run = source => `DO $pb_fixup$ BEGIN EXECUTE convert_from(decode(${source}, 'base64'), 'UTF8'); END $pb_fixup$`;
  if (b64.length <= chunkChars) return [run(`'${b64}'`)];
  const commands = ["SELECT set_config('portabase.routine_def', '', false)"];
  for (let at = 0; at < b64.length; at += chunkChars) {
    commands.push(`SELECT set_config('portabase.routine_def', current_setting('portabase.routine_def') || '${b64.slice(at, at + chunkChars)}', false)`);
  }
  commands.push(run("current_setting('portabase.routine_def')"));
  return commands;
}

/**
 * Target EXECUTE grants to an API role, made by the restoring role, that the
 * same source routine does not have for that role: [{ sig, role }]. Routines
 * absent on the source, or owned by a platform admin on either side, are skipped.
 */
export function planAclRevokes(sourceAclRows, targetAclRows) {
  const source = new Map(sourceAclRows.map(([sig, owner, grants]) => [sig, { owner, roles: new Set(grants.map(([role]) => role)) }]));
  const revokes = [], seen = new Set();
  for (const [sig, owner, grants] of targetAclRows) {
    const src = source.get(sig);
    if (!src || PLATFORM_OWNERS.includes(owner) || PLATFORM_OWNERS.includes(src.owner)) continue;
    for (const [role, grantor] of grants) {
      const key = JSON.stringify([sig, role]);
      if (grantor !== RESTORE_GRANTOR || !API_ROLES.includes(role) || src.roles.has(role) || seen.has(key)) continue;
      seen.add(key);
      revokes.push({ sig: assertSafeSignature(sig), role });
    }
  }
  return revokes;
}

/** Most command characters per psql session when several routines share one (argv stays far below OS limits). */
export const CR_SESSION_CHARS = 100_000;

/**
 * Group routines into psql sessions: [[command, ...], ...]. Each routine's crRestoreCommands stay contiguous and in
 * order (a large routine's sequence starts with set_config('portabase.routine_def', '') so nothing leaks from the
 * previous routine). A session holds at least one routine; a routine over the bound gets a session of its own.
 */
export function batchCrRestores(plan, maxChars = CR_SESSION_CHARS) {
  const sessions = [];
  let current = [], size = 0;
  for (const { b64 } of plan) {
    const commands = crRestoreCommands(b64);
    const chars = commands.reduce((sum, command) => sum + command.length, 0);
    if (current.length && size + chars > maxChars) { sessions.push(current); current = []; size = 0; }
    current.push(...commands); size += chars;
  }
  if (current.length) sessions.push(current);
  return sessions;
}

/** REVOKE statements, batched into --command strings. Never GRANT. */
export function revokeCommands(revokes, batch = REVOKE_BATCH) {
  const statements = revokes.map(({ sig, role }) => {
    if (!API_ROLES.includes(role)) fail('routine_fixup_role_unexpected');
    return `REVOKE EXECUTE ON ROUTINE ${assertSafeSignature(sig)} FROM ${quoteIdent(role)};`;
  });
  const commands = [];
  for (let at = 0; at < statements.length; at += batch) commands.push(statements.slice(at, at + batch).join('\n'));
  return commands;
}

/**
 * Run the fix-up. `client`:
 *   sourceQuery(sql) → stdout   read-only SELECT on the source
 *   targetQuery(sql) → stdout   read-only SELECT on the target
 *   targetExec(commands)        one psql session, each entry one --command
 * Returns counts only: { routines_cr_restored, acl_revokes }.
 */
export async function fixupRoutines(client) {
  // 1. CR bodies (first: CREATE OR REPLACE keeps the ACL, so revokes below stay valid).
  const crSource = parseRows(await client.sourceQuery(CR_ROUTINES_SQL), crRow);
  let restored = 0;
  if (crSource.length) {
    const plan = planCrRestores(crSource, parseRows(await client.targetQuery(BODY_HASHES_SQL), hashRow));
    for (const commands of batchCrRestores(plan)) await client.targetExec(commands);
    restored = plan.length;
    if (restored && planCrRestores(crSource, parseRows(await client.targetQuery(BODY_HASHES_SQL), hashRow)).length) fail('routine_cr_mismatch');
  }

  // 2. EXECUTE grants wider than the source.
  const aclSource = parseRows(await client.sourceQuery(ROUTINE_ACL_SQL), aclRow);
  const revokes = planAclRevokes(aclSource, parseRows(await client.targetQuery(ROUTINE_ACL_SQL), aclRow));
  if (revokes.length) {
    await client.targetExec(revokeCommands(revokes));
    if (planAclRevokes(aclSource, parseRows(await client.targetQuery(ROUTINE_ACL_SQL), aclRow)).length) fail('routine_acl_widened');
  }
  return { routines_cr_restored: restored, acl_revokes: revokes.length };
}

/** Operator line for the bench: counts only. */
export function routineFixupLines(fixup) {
  if (!fixup) return [];
  return [`routine_fixup      routines_cr_restored ${fixup.routines_cr_restored}  acl_revokes ${fixup.acl_revokes}`];
}
