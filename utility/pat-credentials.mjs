/**
 * Supabase access tokens (PATs) for the CLI, the same way the hosted copier uses them (docs/FULL-PROJECT-COPY-PLAN.md).
 *
 * One token per side plus the project ID is all a customer gives. From them the CLI asks Supabase's Management API for:
 *   - the project (it must be active)                       GET  /v1/projects/{ref}                    Project Settings: Read
 *   - the project's secret key, for Storage files           GET  /v1/projects/{ref}/api-keys?reveal    API Keys + API Key Secrets: Read
 *   - a temporary database login                            POST /v1/projects/{ref}/cli/login-role     Database: Read and write
 *   - the database address                                  GET  /v1/projects/{ref}/config/database/pooler   Connection Pooling: Read
 * and removes the login again when the command ends       DELETE /v1/projects/{ref}/cli/login-role.
 *
 * Environment (an explicit SUPABASE_DB_URL / PORTABASE_TARGET_DB_URL always wins; nothing here overrides it):
 *   source       SUPABASE_ACCESS_TOKEN + PORTABASE_PROJECT_REF (or SUPABASE_PROJECT_REF, or config.projectRef)
 *   destination  PORTABASE_TARGET_ACCESS_TOKEN (or SUPABASE_ACCESS_TOKEN when both are in one account)
 *                + PORTABASE_TARGET_PROJECT_REF
 * Tokens and passwords are never printed or written anywhere; they live in this process's environment only.
 */
import { discoverSupabaseProjectCredentials } from '../cloud/runner/supabase-oauth.mjs';

const API = 'https://api.supabase.com';
export const PAT_RE = /^sbp_[A-Za-z0-9_]{16,200}$/;
const REF_RE = /^[a-z0-9]{20}$/;
const POOLER_RE = /^aws-[0-9]+-([a-z0-9-]+)\.pooler\.supabase\.com$/;
const ROLE_RE = /^[a-z_][a-z0-9_]{0,62}$/;

export class PatError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
const fail = (code, message) => { throw new PatError(code, message); };

async function api(fetchImpl, token, path, init = {}) {
  let res;
  try {
    res = await fetchImpl(`${API}${path}`, { ...init, headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', ...(init.headers || {}) } });
  } catch { fail('management_network_error', 'Could not reach the Supabase Management API.'); }
  if (res.status === 401) fail('token_refused', 'Supabase refused the access token (wrong, expired or deleted). Make a new one.');
  if (res.status === 403) fail('token_permission', `The access token lacks a permission for ${path.replace(/^\/v1\/projects\/[a-z0-9]+/, '')}. See "Access token permissions" in the README.`);
  if (res.status === 404) fail('project_not_found', 'Supabase has no project with that ID for this token. Check it is a project ID (after /project/), not your organization ID, and that the token was made for that project.');
  if (!res.ok) fail(`management_http_${res.status}`, `The Supabase Management API answered ${res.status}.`);
  if (res.status === 204) return null;
  const text = await res.text();
  if (!text) return null;
  try { return JSON.parse(text); } catch { fail('management_invalid_response', 'The Supabase Management API returned something unreadable.'); }
  return null;
}

/** Which env names carry each side. */
export const SIDES = Object.freeze({
  source: { token: ['SUPABASE_ACCESS_TOKEN'], ref: ['STANDBYACCOUNT_PROJECT_REF', 'PORTABASE_PROJECT_REF', 'SUPABASE_PROJECT_REF'],
    dbUrl: 'SUPABASE_DB_URL', supabaseUrl: 'SUPABASE_URL', key: 'SUPABASE_SERVICE_ROLE_KEY' },
  target: { token: ['STANDBYACCOUNT_TARGET_ACCESS_TOKEN', 'PORTABASE_TARGET_ACCESS_TOKEN', 'SUPABASE_ACCESS_TOKEN'], ref: ['STANDBYACCOUNT_TARGET_PROJECT_REF', 'PORTABASE_TARGET_PROJECT_REF'],
    dbUrl: 'PORTABASE_TARGET_DB_URL', supabaseUrl: 'PORTABASE_TARGET_SUPABASE_URL', key: 'PORTABASE_TARGET_SERVICE_ROLE_KEY' },
});

const first = (env, names) => names.map(n => env[n]).find(v => typeof v === 'string' && v.trim())?.trim() || '';

/** Whether a side should be resolved from its token: token and project ID present, no explicit database URL. */
export function patSidePlan(side, env = process.env, configRef = '') {
  if (env && side === 'target') {
    if (env.STANDBYACCOUNT_TARGET_DB_URL && !env.PORTABASE_TARGET_DB_URL) env.PORTABASE_TARGET_DB_URL = env.STANDBYACCOUNT_TARGET_DB_URL;
    if (env.STANDBYACCOUNT_TARGET_SUPABASE_URL && !env.PORTABASE_TARGET_SUPABASE_URL) env.PORTABASE_TARGET_SUPABASE_URL = env.STANDBYACCOUNT_TARGET_SUPABASE_URL;
    if (env.STANDBYACCOUNT_TARGET_SERVICE_ROLE_KEY && !env.PORTABASE_TARGET_SERVICE_ROLE_KEY) env.PORTABASE_TARGET_SERVICE_ROLE_KEY = env.STANDBYACCOUNT_TARGET_SERVICE_ROLE_KEY;
  }
  const names = SIDES[side];
  const token = first(env, names.token);
  const ref = first(env, names.ref) || (side === 'source' ? String(configRef || '') : '');
  if (env[names.dbUrl]) return { use: false, reason: 'explicit_db_url' };
  if (!token || !ref) return { use: false, reason: 'no_token' };
  if (!PAT_RE.test(token)) fail('token_format', `The ${side === 'source' ? 'source' : 'destination'} access token does not look like a Supabase access token (it starts with sbp_).`);
  if (!REF_RE.test(ref)) fail('project_ref_format', `The ${side === 'source' ? 'source' : 'destination'} project ID must be exactly 20 lowercase letters and digits (got ${ref.length} characters). Organization IDs are not project IDs.`);
  return { use: true, token, ref };
}

function dbUrl({ host, user, password }) {
  const url = new URL('postgresql://placeholder/postgres');
  url.username = user; url.password = password; url.hostname = host; url.port = '5432';
  url.searchParams.set('sslmode', 'require');
  return url.toString();
}

/**
 * Resolve one side into { dbUrl, supabaseUrl, serviceRoleKey }. `pinSession(dbUrl, side)` makes the temporary login act
 * as postgres (and read-only on the source) and returns the session's current_user; the CLI passes a psql runner.
 */
export async function resolvePatSide({ side, token, ref, fetchImpl = globalThis.fetch, pinSession }) {
  const project = await api(fetchImpl, token, `/v1/projects/${ref}`);
  if (project?.status && !String(project.status).toUpperCase().startsWith('ACTIVE')) fail('project_not_active', `The ${side} project is paused or not ready in Supabase.`);
  let creds;
  try { creds = await discoverSupabaseProjectCredentials({ accessToken: token, projectRef: ref, fetchImpl }); } catch (error) {
    if ([401, 403].includes(error?.status)) fail('token_permission', 'The access token cannot read the project\'s API keys. Give it API Keys: Read and API Key Secrets: Read.');
    fail('secret_key_unavailable', 'Could not get the project\'s secret API key from Supabase.');
  }
  const login = await api(fetchImpl, token, `/v1/projects/${ref}/cli/login-role`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ read_only: false }) });
  if (!ROLE_RE.test(String(login?.role || '')) || typeof login?.password !== 'string' || !login.password) fail('management_invalid_response', 'Supabase returned an unexpected database login.');
  let pooler = null;
  try {
    const config = await api(fetchImpl, token, `/v1/projects/${ref}/config/database/pooler`);
    const entries = Array.isArray(config) ? config : config ? [config] : [];
    const primary = entries.find(e => e?.database_type === 'PRIMARY') || entries[0];
    const host = (/@([a-z0-9-]+\.pooler\.supabase\.com)(?::\d+)?(?:\/|$)/i.exec(String(primary?.connection_string || primary?.connectionString || ''))?.[1] || '').toLowerCase();
    if (POOLER_RE.test(host)) pooler = host;
  } catch (error) { if (error?.code === 'token_permission') throw error; }
  const candidates = [];
  if (pooler && /^[a-z_]+$/.test(login.role)) candidates.push({ host: pooler, user: `${login.role}.${ref}`, password: login.password });
  candidates.push({ host: `db.${ref}.supabase.co`, user: login.role, password: login.password });
  for (const c of candidates) {
    const url = dbUrl(c);
    let who = null;
    try { who = await pinSession(url, side); } catch { who = null; }
    if (who === 'postgres') return { dbUrl: url, supabaseUrl: creds.supabaseUrl, serviceRoleKey: creds.serviceRoleKey, ref, role: login.role, ttlSeconds: Number(login.ttl_seconds) || 0 };
  }
  fail(`${side}_unreachable`, `Could not open the ${side} database with the temporary login. Check the token has Database: Read and write.`);
  return null;
}

/** Remove every temporary CLI login Supabase made for the project. Never throws (the login's own expiry is the backstop). */
export async function dropPatLogins({ token, ref, fetchImpl = globalThis.fetch }) {
  try { await api(fetchImpl, token, `/v1/projects/${ref}/cli/login-role`, { method: 'DELETE' }); return true; } catch { return false; }
}

/**
 * Read-only check of what a scoped token can do, one entry per permission row of docs/CLI-ACCESS-TOKENS.md. Only GET
 * calls, so nothing is created or changed. "Database: Read and write" is proved by the temporary login itself, and the two
 * Edge Function "write" rows are proved by a restore; a read cannot prove them.
 * Returns [{ row, ok, detail }]. A refused token (401) or an unknown project (404) throws PatError, like everywhere else.
 */
export async function checkTokenScope({ token, ref, fetchImpl = globalThis.fetch }) {
  const rows = [
    ['Project Settings: Read', `/v1/projects/${ref}`],
    ['API Keys: Read', `/v1/projects/${ref}/api-keys`],
    ['API Key Secrets: Read', `/v1/projects/${ref}/api-keys?reveal=true`],
    ['Connection Pooling: Read', `/v1/projects/${ref}/config/database/pooler`],
    ['Edge Functions: Read', `/v1/projects/${ref}/functions`],
    ['Edge Function Secrets: Read', `/v1/projects/${ref}/secrets`],
  ];
  const out = [];
  for (const [row, path] of rows) {
    try { await api(fetchImpl, token, path); out.push({ row, ok: true, detail: 'allowed' }); } catch (error) {
      if (error?.code === 'token_permission') out.push({ row, ok: false, detail: 'not allowed: add this row to the token' });
      else throw error;
    }
  }
  return out;
}

/** Supabase's temporary database login lives 5 minutes; a restore (fetch, decrypt, upload) takes longer, so it is renewed. */
export const RENEW_LOGIN_MS = 170_000;

/**
 * Every `ms`, ask for a fresh login and put its password into the side's database URL in `env`, so the next psql the CLI
 * starts connects with a live login. The role stays the same (its session settings were pinned once). A failed renewal is
 * ignored: the current login may still be good, and the next tick tries again. The timer never keeps the process alive.
 */
function renewLoginEvery({ env, dbUrlName, token, ref, ms, fetchImpl, log = () => {}, side = '' }) {
  const timer = setInterval(async () => {
    try {
      const login = await api(fetchImpl, token, `/v1/projects/${ref}/cli/login-role`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ read_only: false }) });
      if (typeof login?.password !== 'string' || !login.password || !env[dbUrlName]) return;
      const url = new URL(env[dbUrlName]);
      if (login.role && decodeURIComponent(url.username).split('.')[0] !== login.role) { log(`Renewed ${side} login names another role; keeping the current one.`); return; } // never switch roles
      url.password = login.password;
      env[dbUrlName] = url.toString();
      if (process.env.PORTABASE_DEBUG_LOGIN) log(`Renewed the ${side} database login.`);
    } catch (error) { log(`Could not renew the ${side} database login (${error?.code || 'error'}); the current one expires soon.`); }
  }, ms);
  timer.unref?.();
  return timer;
}

/**
 * Fill the CLI's usual environment names from access tokens, for each side that has a token and project ID but no
 * explicit database URL. Returns { resolved: ['source', ...], cleanup() }.
 */
export async function applyPatEnv({ env = process.env, sides = ['source', 'target'], configRef = '', fetchImpl = globalThis.fetch, pinSession, log = () => {}, renewMs = RENEW_LOGIN_MS }) {
  const resolved = [];
  const made = [];
  const timers = [];
  const stopRenewing = () => { while (timers.length) clearInterval(timers.pop()); };
  try {
    for (const side of sides) {
      const plan = patSidePlan(side, env, configRef);
      if (!plan.use) continue;
      log(`Using the ${side === 'source' ? 'source' : 'destination'} access token for project ${plan.ref}.`);
      const out = await resolvePatSide({ side, token: plan.token, ref: plan.ref, fetchImpl, pinSession });
      made.push({ token: plan.token, ref: plan.ref });
      const names = SIDES[side];
      env[names.dbUrl] = out.dbUrl;
      if (renewMs > 0) timers.push(renewLoginEvery({ env, dbUrlName: names.dbUrl, token: plan.token, ref: plan.ref, ms: renewMs, fetchImpl, log, side }));
      if (!env[names.supabaseUrl]) env[names.supabaseUrl] = out.supabaseUrl;
      if (!env[names.key]) env[names.key] = out.serviceRoleKey;
      if (side === 'target' && !env.PORTABASE_TARGET_PROJECT_REF) env.PORTABASE_TARGET_PROJECT_REF = plan.ref;
      if (side === 'source' && !env.PORTABASE_PROJECT_REF) env.PORTABASE_PROJECT_REF = plan.ref;
      resolved.push(side);
    }
  } catch (error) {
    stopRenewing();
    for (const m of made) await dropPatLogins({ ...m, fetchImpl });
    throw error;
  }
  return { resolved, cleanup: async () => { stopRenewing(); for (const m of made) await dropPatLogins({ ...m, fetchImpl }); } };
}

/** The token that deploys Edge Functions and creates secret placeholders on the destination. */
export const targetToken = (env = process.env) => first(env, SIDES.target.token);
