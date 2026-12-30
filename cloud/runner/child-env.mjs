/**
 * Minimal environments for child processes (psql, pg_dump, zstd).
 *
 * Children never inherit the whole runner environment: it carries both
 * service-role keys and both database URLs, and every process holding them is
 * readable through /proc/<pid>/environ by anything running as the same user.
 * A child gets only what it needs to start (PATH, HOME, locale, temp dir) plus
 * the PG* values the caller adds for that one connection.
 */
import { X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { isTunnelHost } from './selfhost/tunnel-host.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Process basics only. Windows needs SystemRoot/PATHEXT/TEMP for tools to start. */
const BASE_KEYS = ['PATH', 'Path', 'HOME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR',
  'SystemRoot', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE'];

/** Non-secret libpq tuning a runner may set; never PGPASSWORD/PGPASSFILE/PGSERVICE from the parent. */
const PG_PASSTHROUGH = ['PGCONNECT_TIMEOUT', 'PGAPPNAME', 'PGTZ', 'PGCLIENTENCODING'];

const STRONG_SSLMODES = new Set(['verify-ca', 'verify-full']);
const SSLMODES = new Set(['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full']);

export function childBaseEnv(env = process.env) {
  const out = {};
  for (const key of BASE_KEYS) if (typeof env[key] === 'string') out[key] = env[key];
  return out;
}

/**
 * TLS settings for one libpq connection.
 *
 * PB_PG_CA (absolute path to a CA bundle on the runner) turns on
 * sslmode=verify-full with PGSSLROOTCERT=<that file>, and a weaker sslmode in
 * the URL cannot downgrade it. Without PB_PG_CA: the URL's sslmode, else the
 * runner's PGSSLMODE (+ PGSSLROOTCERT), else `require` (encrypted, server
 * certificate NOT checked).
 */
export function postgresSslEnv(urlSslmode, env = process.env, { exists = existsSync } = {}) {
  const ca = env.PB_PG_CA;
  if (ca) {
    if (!isAbsolute(ca) || !exists(ca)) fail('pg_ca_missing');
    return { PGSSLMODE: 'verify-full', PGSSLROOTCERT: ca };
  }
  const mode = urlSslmode || env.PGSSLMODE || 'require';
  if (!SSLMODES.has(mode)) fail('invalid_sslmode');
  const out = { PGSSLMODE: mode };
  // verify-ca/verify-full without one: libpq falls back to ~/.postgresql/root.crt (HOME is passed).
  if (env.PGSSLROOTCERT && STRONG_SSLMODES.has(mode)) out.PGSSLROOTCERT = env.PGSSLROOTCERT;
  return out;
}

/**
 * Start-of-job gate for a runner that must verify every database certificate (the copier image).
 * PB_PG_CA must be an absolute path to a readable file holding a CA certificate; otherwise this throws the fixed code
 * `pg_ca_unavailable` (never a fallback to `require`). Reads the file only to prove it is usable; nothing is connected.
 */
export function assertPostgresCaReady(env = process.env, { read = readFileSync } = {}) {
  const ca = env.PB_PG_CA;
  if (!ca || !isAbsolute(ca)) fail('pg_ca_unavailable');
  try {
    if (!new X509Certificate(read(ca)).ca) fail('pg_ca_unavailable');
  } catch { fail('pg_ca_unavailable'); }
}

/**
 * Parses a libpq `options` string into individual settings.
 * A setting is either `-c name=value` or a bare token we must not silently drop.
 */
function parsePgOptions(value) {
  const tokens = String(value || '').trim().split(/\s+/).filter(Boolean);
  const items = [];
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i] === '-c' && i + 1 < tokens.length) {
      const setting = tokens[i + 1];
      i += 1;
      const eq = setting.indexOf('=');
      items.push({
        kind: 'c',
        key: eq === -1 ? setting : setting.slice(0, eq),
        text: setting,
      });
    } else {
      items.push({ kind: 'raw', key: tokens[i], text: tokens[i] });
    }
  }
  return items;
}

/**
 * Merges two libpq `options` strings instead of letting one overwrite the other.
 *
 * The database URL carries the session settings the connection needs (`-c role=…`
 * to act as the job's Postgres role); the runner carries its own guard
 * (`-c default_transaction_read_only=on`). Overwriting would drop one of them:
 * losing `role` turns the job into an unprivileged role, losing the read-only
 * guard turns a dump into a write. The URL's settings are applied first and the
 * runner's value wins for a setting both set, so a guard is never downgraded.
 */
export function mergePgOptions(urlOptions, extraOptions) {
  const items = [...parsePgOptions(urlOptions), ...parsePgOptions(extraOptions)];
  const merged = [];
  const position = new Map();
  for (const item of items) {
    const at = position.get(item.key);
    if (at === undefined) {
      position.set(item.key, merged.length);
      merged.push(item);
    } else {
      merged[at] = item;
    }
  }
  const out = [];
  for (const item of merged) {
    if (item.kind === 'c') out.push('-c', item.text);
    else out.push(item.text);
  }
  return out.join(' ');
}

/**
 * The session settings a database URL may carry.
 *
 * libpq's `options` runs server settings at connect time, and the copy connects
 * as a superuser role (`role=postgres`), so a URL that could carry
 * `session_preload_libraries` would be able to load code into the database
 * server. Only the settings a copy actually needs are honoured; anything else is
 * dropped rather than passed on.
 */
const SAFE_PG_SETTINGS = new Set([
  'role', 'application_name', 'statement_timeout', 'idle_in_transaction_session_timeout',
  'lock_timeout', 'default_transaction_read_only', 'default_transaction_isolation',
  'timezone', 'datestyle', 'client_encoding',
]);

/**
 * Filters a database URL's `options` down to the settings the copy may use.
 *
 * A value that is not a plain `-c name=value` list is dropped entirely; a
 * setting outside the allowlist is dropped on its own, so a URL that also asks
 * for `role=postgres` keeps it.
 */
export function safePgOptions(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  const tokens = raw.split(/\s+/);
  const kept = [];
  for (let i = 0; i < tokens.length; i += 2) {
    if (tokens[i] !== '-c') return '';
    const setting = tokens[i + 1] || '';
    const eq = setting.indexOf('=');
    if (eq <= 0) return '';
    const name = setting.slice(0, eq);
    const val = setting.slice(eq + 1);
    if (!SAFE_PG_SETTINGS.has(name)) continue;
    if (!/^[A-Za-z0-9_.,:@/+=-]{0,200}$/.test(val)) return '';
    kept.push('-c', setting);
  }
  return kept.join(' ');
}

/** Environment for a psql/pg_dump child connecting to `dbUrl`. */
export function postgresChildEnv(dbUrl, extra = {}, env = process.env, deps = {}) {
  let url;
  try { url = new URL(dbUrl); } catch { fail('invalid_database_url'); }
  const out = childBaseEnv(env);
  for (const key of PG_PASSTHROUGH) if (typeof env[key] === 'string') out[key] = env[key];
  const pgOptions = mergePgOptions(safePgOptions(url.searchParams.get('options')), typeof extra.PGOPTIONS === 'string' ? extra.PGOPTIONS : '');
  return {
    ...out, ...extra,
    ...(pgOptions ? { PGOPTIONS: pgOptions } : {}),
    PGHOST: url.hostname, PGPORT: url.port || '5432',
    PGUSER: decodeURIComponent(url.username), PGPASSWORD: decodeURIComponent(url.password),
    PGDATABASE: decodeURIComponent(url.pathname.replace(/^\//, '')) || 'postgres',
    // Our own reserved name for the SSH tunnel to a self-hosted destination: the tunnel encrypts and proves the server, and its Postgres has
    // no certificate. The name is not a real domain and the enclave's only way out refuses it, so nothing can travel outside the tunnel.
    ...(isTunnelHost(url.hostname) ? { PGSSLMODE: 'disable' } : postgresSslEnv(url.searchParams.get('sslmode'), env, deps)),
  };
}
