/**
 * The database side of the copy's own checks.
 *
 * Two things live here because they must not drift apart: how a connection is opened
 * (TLS, timeouts, and the session settings the URL carries) and the question that
 * decides whether the copy may run at all — who the session really is.
 *
 * The copy connects as a temporary CLI login role and asks the session to act as
 * `postgres` (`options=-c role=postgres`). That only works when the role is a member
 * of `postgres`: a host that drops the settings leaves the session as the login role,
 * and then the restore would create every object as that role instead of postgres.
 * So the identity is checked, never assumed.
 */
import { X509Certificate } from 'node:crypto';
import pg from 'pg';
import { safePgOptions } from '../../cloud/runner/child-env.mjs';
import { SUPABASE_ROOT_CA_PEM } from './supabase-ca.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

export const CONNECT_TIMEOUT_MS = 2500;
export const QUERY_TIMEOUT_MS = 2500;
/** The identity check runs inside the synchronous start budget: it is short. */
export const SESSION_CHECK_TIMEOUT_MS = 3000;
const safeCode = error => String(error?.code || 'unknown').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 40);

/**
 * Supabase root CA for the DB probe. The public Supabase Root 2021 CA ships with the code
 * (supabase-ca.mjs); env PB_SUPABASE_DB_CA_PEM (PEM, or base64 of PEM) is an optional override.
 * A set-but-invalid override returns null (the DB probe then refuses to connect: fail closed,
 * never a silent fallback past a broken override).
 */
export function supabaseCaFromEnv(env = process.env) {
  let text = String(env.PB_SUPABASE_DB_CA_PEM || '').trim();
  if (!text) return SUPABASE_ROOT_CA_PEM;
  if (!text.includes('-----BEGIN CERTIFICATE-----')) {
    try { text = Buffer.from(text, 'base64').toString('utf8'); } catch { return null; }
  }
  try { return new X509Certificate(text).ca ? text : null; } catch { return null; }
}

/** Explicit connection fields: URL query params (sslmode=…) cannot weaken TLS. */
export function pgConfig(dbUrl, ca) {
  const url = new URL(dbUrl);
  const decode = value => { try { return decodeURIComponent(value); } catch { fail('probe_failed'); } };
  // The URL's session settings (e.g. `options=-c role=postgres`) are what make the
  // connection act as the job's Postgres role. Only plain `-c name=value` settings
  // are honoured; anything else is dropped.
  const options = safePgOptions(url.searchParams.get('options'));
  return {
    host: url.hostname, port: Number(url.port || 5432), user: decode(url.username), password: decode(url.password),
    database: decode(url.pathname.replace(/^\//, '')) || 'postgres',
    ...(options ? { options } : {}),
    // verify-full: chain to the Supabase CA only, and hostname must match (node's default checkServerIdentity).
    ssl: { ca, rejectUnauthorized: true, servername: url.hostname },
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS, query_timeout: QUERY_TIMEOUT_MS,
  };
}

/**
 * Who the session really is. `current_user` is `postgres` only when the session
 * settings were applied and the login role is a member of `postgres`.
 */
export const SESSION_ROLE_SQL = `SELECT current_user::text AS current_user,
  session_user::text AS session_user`;

/** The session acts as postgres: the copy creates (and owns) what it writes. */
export const isPostgresSession = identity => identity?.current_user === 'postgres';

/**
 * Stores the session settings on the temporary login role itself. Supabase's pooler
 * drops startup `options`, so a role setting is the only way both the control plane
 * and every job tool get them. The role is per-project and dropped after the job.
 * The source also gets read-only here: on the pooler, its read-only guard depends on it.
 * Resolves true only when every statement ran.
 */
export async function pinSessionDefaults(dbUrl, { side, Client = pg.Client, ca = null, timeoutMs = SESSION_CHECK_TIMEOUT_MS, onError = null } = {}) {
  if (!ca) return false;
  const client = new Client({ ...pgConfig(dbUrl, ca), connectionTimeoutMillis: timeoutMs, query_timeout: timeoutMs });
  client.on?.('error', () => {});
  try { await client.connect(); } catch (error) { console.warn(`copy_session_pin_connect_failed code=${safeCode(error)}`); onError?.(`pin_connect:${safeCode(error)}`); return false; }
  try {
    // A login that is already pinned runs as `postgres`, so CURRENT_USER below would be the customer's
    // own role: a read-only default written there would break their app. Never alter it.
    const session = (await client.query(`SELECT current_user::text AS current_user, session_user::text AS session_user,
      COALESCE((SELECT rolconfig FROM pg_catalog.pg_roles WHERE rolname = session_user), '{}')::text[] AS config`)).rows?.[0];
    if (!session || !/^cli_login_[a-z0-9_]*$/.test(session.session_user || '')) return false;
    if (session.current_user !== session.session_user) {
      const readOnly = (session.config || []).includes('default_transaction_read_only=on');
      return session.current_user === 'postgres' && (side === 'target' ? !readOnly : readOnly);
    }
    await client.query("ALTER ROLE CURRENT_USER SET role = 'postgres'");
    if (side !== 'target') await client.query('ALTER ROLE CURRENT_USER SET default_transaction_read_only = on');
    return true;
  } catch (error) {
    console.warn(`copy_session_pin_failed code=${safeCode(error)}`);
    onError?.(`pin:${safeCode(error)}`);
    return false;
  } finally {
    await client.end().catch(() => {});
  }
}

/**
 * One session's identity on a connection.
 *
 * null when it cannot be told: no CA (the connection would not be verified), the host
 * refused the connection, or the question failed. A null answer is never a "yes".
 */
export async function sessionIdentity(dbUrl, { Client = pg.Client, ca = null, timeoutMs = SESSION_CHECK_TIMEOUT_MS, onError = null } = {}) {
  if (!ca) return null;
  const client = new Client({ ...pgConfig(dbUrl, ca), connectionTimeoutMillis: timeoutMs, query_timeout: timeoutMs });
  client.on?.('error', () => {});
  try { await client.connect(); } catch (error) { console.warn(`copy_session_connect_failed code=${safeCode(error)}`); onError?.(`connect:${safeCode(error)}`); return null; }
  try {
    const { rows } = await client.query(SESSION_ROLE_SQL);
    const row = rows?.[0] || {};
    return {
      current_user: typeof row.current_user === 'string' ? row.current_user : '',
      session_user: typeof row.session_user === 'string' ? row.session_user : '',
    };
  } catch {
    return null;
  } finally {
    await client.end().catch(() => {});
  }
}
