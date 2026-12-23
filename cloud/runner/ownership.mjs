/**
 * Ownership rewrite for restoring as a non-superuser (Supabase `postgres`).
 *
 * pg_dump emits one `ALTER <kind> <object> OWNER TO "<role>";` line per
 * object. As a non-superuser the restore can only give an object to a role
 * it can SET ROLE to, and that role also needs CREATE on the object's schema.
 * Real-run failures were:
 *   - `OWNER TO "supabase_admin"` (and similar platform admin roles):
 *     postgres can never become them. Those lines are DROPPED; the object
 *     stays owned by the restoring user.
 *   - OWNER TO a copied role ("must be able to SET ROLE"): fixed by
 *     granting each created role to CURRENT_USER (see idempotentRolesSql).
 *   - OWNER TO a role lacking CREATE on the schema ("permission denied for
 *     schema"): every OWNER TO a role other than postgres is DEFERRED to the
 *     end of the file. Each one is wrapped in a DO block that catches
 *     insufficient_privilege, raises a fixed NOTICE marker and moves on, so
 *     the object stays owned by postgres. The restore counts the markers;
 *     the count goes to the private log only.
 *
 * Lines inside dollar-quoted function bodies are never touched.
 */
import { dollarState } from './clean-target.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

export const KEPT_OWNERS = Object.freeze(['postgres']);
/**
 * Platform roles that will not exist on the target: postgres can never become them.
 *
 * `supabase_*_admin` are the platform's admin roles. `cli_login_*` is the temporary
 * CLI login role the platform mints per project (the copy's own connection role):
 * it belongs to the source project and expires on its own, so it is never recreated
 * on the target and no object may be pointed at it.
 */
export const DROPPED_OWNER = /^(?:supabase_(?:[a-z0-9_]+_)?admin|cli_login_[a-z0-9_]*)$/;
export const OWNER_SKIPPED_MARKER = 'portabase_owner_skipped';
/** Custom SQLSTATE on the skip NOTICE: psql runs with VERBOSITY=sqlstate, which prints only the code. */
export const OWNER_SKIPPED_SQLSTATE = 'PB001';

const OWNER_LINE = /^ALTER [A-Z][A-Z ]* .* OWNER TO ("(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*);$/;

/** keep | drop | defer for one top-level line (null = not an OWNER TO line). */
export function ownerAction(line) {
  const match = OWNER_LINE.exec(line);
  if (!match) return null;
  const owner = match[1].startsWith('"') ? match[1].slice(1, -1).replaceAll('""', '"') : match[1].toLowerCase();
  if (KEPT_OWNERS.includes(owner)) return 'keep';
  if (DROPPED_OWNER.test(owner)) return 'drop';
  return 'defer';
}

/**
 * Line-by-line transform for schema.sql. `apply(line)` returns the line to
 * write (or null to omit it). `tail()` returns the deferred block for the end
 * of backup.sql. `counts` holds dropped/deferred numbers.
 */
export function createOwnershipTransform() {
  let body = null;
  const deferred = [];
  const counts = { dropped: 0, deferred: 0 };
  return {
    counts,
    apply(line) {
      const topLevel = body === null;
      body = dollarState(line, body);
      const action = topLevel ? ownerAction(line) : null;
      if (action === 'drop') { counts.dropped++; return null; }
      if (action === 'defer') {
        if (line.includes('$portabase_owner$')) fail('invalid_owner_statement');
        deferred.push(line); counts.deferred++; return null;
      }
      return line;
    },
    tail() {
      if (!deferred.length) return '';
      return `\n-- portabase: deferred ownership (skipped when the role cannot own the object here)\n${deferred.map(line =>
        `DO $portabase_owner$ BEGIN ${line} EXCEPTION WHEN insufficient_privilege THEN RAISE NOTICE USING ERRCODE = '${OWNER_SKIPPED_SQLSTATE}', MESSAGE = '${OWNER_SKIPPED_MARKER}'; END $portabase_owner$;`).join('\n')}\n`;
    },
  };
}

/**
 * The platform's temporary CLI login role.
 *
 * Supabase mints one of these per project for `db dump --linked` — the copy's own
 * connection role. It is not part of the customer's data: it must not be recreated on
 * the target, and no membership may point at it.
 */
export const CLI_LOGIN_ROLE = /^cli_login_[a-z0-9_]*$/;

/** A cli_login role mentioned in a line, quoted or not. */
const CLI_LOGIN_MENTION = /(?<![A-Za-z0-9_])"?cli_login_[A-Za-z0-9_]*"?/;
/** A membership statement: GRANT/REVOKE of a role list to/from a role list. */
const ROLE_MEMBERSHIP = /^(GRANT|REVOKE) ("(?:[^"]|"")+"(?:, "(?:[^"]|"")+")*) (TO|FROM) ("(?:[^"]|"")+"(?:, "(?:[^"]|"")+")*)/;

const unquote = name => (name.startsWith('"') ? name.slice(1, -1).replaceAll('""', '"') : name);

/**
 * Removes every trace of a `cli_login_*` role from a roles dump.
 *
 * The dump is the platform's own roles file. A cli_login role in it belongs to the
 * source project and expires on its own; recreating it on the target would either
 * collide with the target's own login role or leave a role nobody can use. So the
 * role itself is dropped, and a membership that names it is dropped with it — except
 * when the membership also names customer roles: then only the cli_login entry is
 * removed, because the customer grant is real data the copy has to carry.
 */
export function stripCliLoginRoles(text) {
  return String(text || '').split('\n').flatMap(line => {
    if (!CLI_LOGIN_MENTION.test(line)) return [line];
    const membership = ROLE_MEMBERSHIP.exec(line);
    if (!membership) return []; // the role itself (CREATE/ALTER ROLE): drop the line
    const granted = membership[2].split(', ').filter(name => !CLI_LOGIN_ROLE.test(unquote(name)));
    const grantees = membership[4].split(', ').filter(name => !CLI_LOGIN_ROLE.test(unquote(name)));
    if (!granted.length || !grantees.length) return [];
    const rest = line.slice(membership[0].length);
    return [`${membership[1]} ${granted.join(', ')} ${membership[3]} ${grantees.join(', ')}${rest}`];
  }).join('\n');
}

/**
 * Make role creation idempotent and usable: each `CREATE ROLE "x" ...;` from
 * the roles dump becomes a DO block that ignores duplicate_object, followed by
 * a guarded `GRANT "x" TO CURRENT_USER` so the restoring (non-superuser) user
 * can later SET ROLE to it for OWNER TO. The ALTER ROLE / GRANT lines that
 * follow still apply attributes and memberships.
 *
 * The platform's temporary `cli_login_*` roles are removed first: they belong to
 * the source project, they expire on their own, and the target must not inherit
 * them.
 */
export function idempotentRolesSql(text) {
  return stripCliLoginRoles(text).split('\n').flatMap(line => {
    const match = /^CREATE ROLE ("(?:[^"]|"")+")(?: .*)?;$/.exec(line);
    if (!match) return [line];
    if (line.includes('$portabase_role$')) fail('invalid_role_name');
    return [
      `DO $portabase_role$ BEGIN ${line} EXCEPTION WHEN duplicate_object THEN NULL; END $portabase_role$;`,
      `DO $portabase_role$ BEGIN GRANT ${match[1]} TO CURRENT_USER; EXCEPTION WHEN insufficient_privilege OR invalid_grant_operation THEN NULL; END $portabase_role$;`,
    ];
  }).join('\n');
}
