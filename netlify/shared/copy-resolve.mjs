/**
 * Turns a Supabase project reference into a connection the copy engine can use.
 *
 * The browser never sees a database password and the customer never hands
 * Portabase their `postgres` password. The customer signs in to Supabase with
 * OAuth, picks a project, and this module asks the Supabase Management API for
 * a short-lived login role for that project:
 *
 *   POST /v1/projects/{ref}/cli/login-role  {"read_only": true|false}
 *     -> 201 { role, password, ttl_seconds }
 *
 * That is the endpoint the Supabase CLI itself uses for `db dump --linked`. The
 * platform creates and owns the role: we never run CREATE ROLE, so no password
 * is ever sent as SQL (nothing lands in pg_stat_statements or the project's log
 * explorer), and the role stops working on its own when its TTL runs out.
 *
 *   - both sides ask for the role that is a member of `postgres`, so the connection
 *     can act as `postgres` (`options=-c role=postgres`). The source is additionally
 *     kept read-only by the session itself (`default_transaction_read_only=on`):
 *     pg_dump needs BYPASSRLS, so it has to be postgres, but the copy only reads.
 *
 * The role name (never the password) is what the control plane keeps, so it can
 * drop the role again:
 *
 *   DELETE /v1/projects/{ref}/cli/login-role
 */
import { SUPABASE_POOLER_RE } from '../../cloud/enclave-job/job.mjs';
import { discoverSupabaseProjectCredentials } from '../../cloud/runner/supabase-oauth.mjs';
import { isPostgresSession, sessionIdentity, supabaseCaFromEnv } from './copy-db.mjs';

const fail = (code, message, status = 400) => {
  throw Object.assign(new Error(message || code), { code, status });
};

/** The Management API path that mints (and drops) the CLI login roles. */
export const LOGIN_ROLE_PATH = '/cli/login-role';
/** The session settings the target connection needs to act as the job's Postgres role. */
export const COPY_ROLE_OPTIONS = '-c role=postgres';
/**
 * The same for the source, plus the read-only guard: the source is only ever read
 * from. It travels with the connection, so every session on that URL is read-only —
 * the runner's own guard says the same thing.
 */
export const SOURCE_ROLE_OPTIONS = '-c role=postgres -c default_transaction_read_only=on';
/** A Supabase project ref is exactly 20 lowercase alphanumerics. */
const PROJECT_REF_RE = /^[a-z0-9]{20}$/;
/** A role name the platform handed back: a plain Postgres identifier. */
const ROLE_NAME_RE = /^[a-z_][a-z0-9_]{0,62}$/;
/**
 * The pooler user is `<role>.<ref>`, and the engine only accepts a role made of
 * lower-case letters and underscores there (`/^[a-z_]{1,63}\.([a-z0-9]{20})$/`).
 * A role that cannot be named there means the direct host, never a loosened
 * engine rule.
 */
const POOLER_ROLE_RE = /^[a-z_]{1,63}$/;

/** The project ref a request named, or null when it is not a project ref. */
export function parseProjectRef(value) {
  const raw = String(value ?? '').trim().toLowerCase();
  return PROJECT_REF_RE.test(raw) ? raw : null;
}

/**
 * The project ref of one side of a copy request, or null when the request is not
 * in the shape we accept.
 *
 * Only `{ projectRef }` is allowed. A body that also carries a database URL, a
 * service-role key or anything else is refused rather than quietly ignored: the
 * browser must not be able to hand us a connection, and a customer who pastes one
 * deserves to be told so.
 */
export function parseRefSide(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (Object.keys(value).some(key => key !== 'projectRef')) return null;
  return parseProjectRef(value.projectRef);
}

/** A role name we are willing to record: a plain lower-case Postgres identifier. */
export function isLoginRoleName(name) {
  return typeof name === 'string' && ROLE_NAME_RE.test(name);
}

/**
 * Whether the role can be used as the pooler user `<role>.<ref>`.
 * The engine's own rule is the yardstick; this never widens it.
 */
export function loginRoleFitsPoolerUser(name) {
  return typeof name === 'string' && POOLER_ROLE_RE.test(name);
}

async function managementJson(fetchImpl, url, token, init = {}) {
  let res;
  try {
    res = await fetchImpl(url, {
      ...init,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(init.headers || {}),
      },
    });
  } catch {
    fail('management_network_error', 'Could not reach the Supabase Management API', 502);
  }
  if (!res.ok) fail(`management_http_${res.status}`, 'The Supabase Management API rejected the request', res.status);
  if (res.status === 204) return null;
  try {
    return await res.json();
  } catch {
    fail('management_invalid_response', 'The Supabase Management API returned a non-JSON response', 502);
  }
  return null;
}

/** The project's region and status. */
export async function fetchSupabaseProject({ token, projectRef, fetchImpl = fetch }) {
  const ref = parseProjectRef(projectRef);
  if (!ref) fail('invalid_project_ref');
  const project = await managementJson(fetchImpl, `https://api.supabase.com/v1/projects/${ref}`, token);
  return {
    ref,
    name: String(project?.name || ref),
    region: String(project?.region || ''),
    status: String(project?.status || ''),
  };
}

/**
 * The session pooler host for a project, with the region it encodes.
 * `null` when the project has no usable pooler (the caller falls back to the
 * direct connection).
 */
export async function fetchSupabasePooler({ token, projectRef, fetchImpl = fetch }) {
  const ref = parseProjectRef(projectRef);
  if (!ref) fail('invalid_project_ref');
  let config;
  try {
    config = await managementJson(fetchImpl, `https://api.supabase.com/v1/projects/${ref}/config/database/pooler`, token);
  } catch {
    return null;
  }
  const entries = Array.isArray(config) ? config : (config ? [config] : []);
  const primary = entries.find(entry => entry?.database_type === 'PRIMARY') || entries[0] || null;
  const connectionString = String(primary?.connection_string || primary?.connectionString || '');
  const host = (/@([a-z0-9-]+\.pooler\.supabase\.com)(?::\d+)?(?:\/|$)/i.exec(connectionString)?.[1] || '').toLowerCase();
  if (!host || !SUPABASE_POOLER_RE.test(host)) return null;
  return { host, region: SUPABASE_POOLER_RE.exec(host)?.[1] || '' };
}

/**
 * Mints a temporary CLI login role for a project.
 *
 * `readOnly` asks for the platform's read-only role; `false` asks for the role that
 * is a member of `postgres`, which is what a copy needs on both sides (the source is
 * kept read-only by the session, not by the role).
 *
 * The password is only ever used inside the connection URL. It is never logged,
 * never returned to the browser and never written to the job row.
 */
export async function createLoginRole({ token, projectRef, readOnly = false, fetchImpl = fetch } = {}) {
  const ref = parseProjectRef(projectRef);
  if (!ref) fail('invalid_project_ref');
  const body = await managementJson(fetchImpl, `https://api.supabase.com/v1/projects/${ref}${LOGIN_ROLE_PATH}`, token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ read_only: Boolean(readOnly) }),
  });
  const role = typeof body?.role === 'string' ? body.role : '';
  const password = typeof body?.password === 'string' ? body.password : '';
  const ttl = Number(body?.ttl_seconds);
  if (!isLoginRoleName(role) || !password) {
    fail('management_invalid_response', 'The Supabase Management API returned an unexpected login role', 502);
  }
  return {
    role,
    password,
    // How long the role stays usable. The platform decides this: it can be
    // shorter than the copy it carries, which is why it is recorded on the job.
    ttlSeconds: Number.isSafeInteger(ttl) && ttl > 0 ? ttl : 0,
  };
}

/**
 * Drops the CLI login roles of a project.
 *
 * The endpoint is per project: it removes every CLI login role the platform
 * minted for it. That is why the control plane records the project, not only
 * the role name.
 */
export async function deleteLoginRoles({ token, projectRef, fetchImpl = fetch } = {}) {
  const ref = parseProjectRef(projectRef);
  if (!ref) fail('invalid_project_ref');
  await managementJson(fetchImpl, `https://api.supabase.com/v1/projects/${ref}${LOGIN_ROLE_PATH}`, token, { method: 'DELETE' });
  return true;
}

/**
 * The connection one side of the copy uses.
 *
 * The pooler is preferred: it is the host that accepts a connection from outside the
 * project's network. But the session has to act as `postgres` on it, and a host that
 * drops the session settings leaves the session as the temporary login role — then
 * the restore would create every object as that role instead of postgres, and pg_dump
 * would hit RLS. So the pooler is only used when the session really is postgres on
 * it; otherwise the direct host is used.
 *
 * When the direct host is not postgres either, the copy is refused: a code says why.
 */
async function pickSession(candidates, { side, ca, checkSession, prepareSession, attempts = 1, retryDelayMs = 2000, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  const check = typeof checkSession === 'function' ? checkSession : (dbUrl => sessionIdentity(dbUrl, { ca }));
  let answered = false;
  // One dropped connection must not end a copy (2026-11-19 20:47 UTC: the login worked on the pooler, the next
  // connection got no answer, the run stopped as source_unreachable). Only "no answer at all" is tried again:
  // an answer that is not postgres is a fact, not a hiccup.
  const rounds = Number.isInteger(attempts) && attempts > 1 ? Math.min(attempts, 5) : 1;
  for (let round = 1; round <= rounds && !answered; round += 1) {
  if (round > 1) { console.warn(`copy_session_retry side=${side} round=${round}`); await sleep(retryDelayMs * (round - 1)); }
  for (const candidate of candidates) {
    const dbUrl = buildDbUrl({ ...candidate, side });
    // Applied first: the pooler ignores the URL's session settings.
    if (typeof prepareSession === 'function') await Promise.resolve(prepareSession(dbUrl)).catch(() => false);
    let identity = await Promise.resolve(check(dbUrl)).catch(() => null);
    // A pooled server connection can briefly predate the new role setting.
    if (identity && !isPostgresSession(identity) && typeof prepareSession === 'function') {
      await new Promise(resolve => setTimeout(resolve, 400));
      identity = await Promise.resolve(check(dbUrl)).catch(() => identity);
    }
    if (!identity) continue; // could not be told: try the next candidate
    answered = true;
    if (isPostgresSession(identity)) return { candidate, dbUrl };
  }
  }
  fail(answered ? `${side}_not_postgres` : `${side}_unreachable`);
}

/** The connection URL for one candidate host. */
function buildDbUrl({ host, user, password, side }) {
  const url = new URL('postgresql://placeholder/postgres');
  url.username = user;
  url.password = password;
  url.hostname = host;
  url.port = '5432';
  url.searchParams.set('options', side === 'target' ? COPY_ROLE_OPTIONS : SOURCE_ROLE_OPTIONS);
  url.searchParams.set('sslmode', 'require');
  return url.toString();
}

/**
 * Resolves one side of a copy (source or destination) into the endpoint shape the
 * engine already understands: { dbUrl, supabaseUrl, serviceRoleKey }.
 *
 * `region`, `roleName` and `ttlSeconds` are extra control-plane fields: the
 * region lets the precheck compare source and destination regions, the role name
 * and its lifetime let the control plane clean the role up. None of them is part
 * of the engine's job secret.
 *
 * `checkSession` answers "is this session postgres on this connection?". It is
 * injected so the caller can use its own CA (and so the behaviour can be tested
 * without a database). Without it, the bundled Supabase CA is used.
 */
/** Runs one Management API step; a failure carries the step's name (a fixed word, never a value) so the run log can say which call was refused. */
const atStep = async (step, run) => { try { return await run(); } catch (error) { if (error && typeof error === 'object' && !error.step) error.step = step; throw error; } };

export async function resolveCopyEndpoint({
  token, projectRef, side = 'source', fetchImpl = fetch, onRoleCreated = null,
  ca = supabaseCaFromEnv(), checkSession = null, prepareSession = null,
  // How many times the database session check is tried when no host answers. The copier asks for more than one.
  sessionAttempts = 1, sessionRetryDelayMs = 2000, sleep = undefined,
} = {}) {
  const ref = parseProjectRef(projectRef);
  if (!ref) fail('invalid_project_ref');
  if (!token || typeof token !== 'string') fail('missing_access_token');

  const project = await atStep('project_details', () => fetchSupabaseProject({ token, projectRef: ref, fetchImpl }));
  // A paused or deleted project will not accept a connection: say so plainly
  // instead of letting the copy die later with a confusing database error.
  if (project.status && !project.status.toUpperCase().startsWith('ACTIVE')) fail('project_not_active');

  const credentials = await atStep('api_keys', () => discoverSupabaseProjectCredentials({ accessToken: token, projectRef: ref, fetchImpl }));

  // Both sides need a role that is a member of `postgres`: the target has to own what
  // it creates, and the source is dumped by pg_dump, which needs BYPASSRLS. The
  // source stays read-only through the session setting, not through the role.
  const login = await atStep('database_login', () => createLoginRole({ token, projectRef: ref, readOnly: false, fetchImpl }));

  // The role exists now. Hand its name to the caller before anything else can
  // fail, so the pending-cleanup ledger knows about it even if this function
  // dies on the next line. If the handover itself fails, the role is dropped
  // here: a role nobody knows about is a role nobody can clean up.
  if (typeof onRoleCreated === 'function') {
    try {
      await onRoleCreated({ roleName: login.role, ttlSeconds: login.ttlSeconds });
    } catch (error) {
      try { await deleteLoginRoles({ token, projectRef: ref, fetchImpl }); } catch { /* the TTL is the backstop */ }
      throw error;
    }
  }

  const pooler = await fetchSupabasePooler({ token, projectRef: ref, fetchImpl });
  // The pooler user is `<role>.<ref>`. A role we cannot name there (digits in
  // it, say) means the direct host: the engine's rule stays as it is.
  const poolerUsable = Boolean(pooler?.host) && loginRoleFitsPoolerUser(login.role);
  // Use the pooler only when it is a Supabase pooler host in the project's own
  // region; otherwise connect directly. A pooler in another region would send
  // the copy across regions and the region check would flag it.
  const usePooler = poolerUsable && (!project.region || !pooler.region || pooler.region === project.region);

  const candidates = [];
  if (usePooler) {
    candidates.push({ connection: 'pooler', host: pooler.host, user: `${login.role}.${ref}`, password: login.password });
  }
  candidates.push({ connection: 'direct', host: `db.${ref}.supabase.co`, user: login.role, password: login.password });

  console.info(`copy_session_candidates side=${side} pooler=${usePooler} found=${Boolean(pooler?.host)}`);
  const { candidate, dbUrl } = await pickSession(candidates, { side, ca, checkSession, prepareSession, attempts: sessionAttempts, retryDelayMs: sessionRetryDelayMs, ...(sleep ? { sleep } : {}) });

  return {
    dbUrl,
    supabaseUrl: credentials.supabaseUrl,
    serviceRoleKey: credentials.serviceRoleKey,
    region: project.region || (candidate.connection === 'pooler' ? pooler.region : ''),
    roleName: login.role,
    ttlSeconds: login.ttlSeconds,
    ref,
    side,
    connection: candidate.connection,
  };
}

/**
 * Drops the login roles of a finished job.
 *
 * The DELETE is per project, so one call per project is enough — and it removes
 * every CLI login role the platform minted for it, ours included.
 *
 * `outstanding` holds the role entries that could not be cleaned, so the caller
 * keeps them recorded instead of claiming they are gone. One project's failure
 * never hides another's.
 *
 * `deleteRole` exists so the flow can inject its own per-project delete.
 */
export async function cleanupEphemeralRoles({ token, roles = [], fetchImpl = fetch, deleteRole = deleteLoginRoles } = {}) {
  const byProject = new Map();
  const outstanding = [];
  for (const role of roles) {
    const ref = parseProjectRef(role?.projectRef);
    if (!ref) {
      outstanding.push(role); // not a project: nothing to ask the platform about
      continue;
    }
    const entries = byProject.get(ref) || [];
    entries.push(role);
    byProject.set(ref, entries);
  }
  let dropped = 0;
  for (const [ref, entries] of byProject) {
    try {
      await deleteRole({ token, projectRef: ref, fetchImpl });
      dropped += entries.length;
    } catch {
      outstanding.push(...entries); // not dropped: keep it, and say so
    }
  }
  return { dropped, outstanding };
}
