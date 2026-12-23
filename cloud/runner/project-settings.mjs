/**
 * Project settings through the Management API (plan: Track B). Copies what a project is configured to do, the things pg_dump,
 * Storage and Edge Functions never carry: Auth configuration, third-party and SAML sign-in providers, Data API, Postgres and
 * pooler configuration, SSL enforcement, Storage and Realtime configuration, and network restrictions.
 *
 * Rules, each one tested:
 *   - The source is only ever READ (GET). Every write goes to the destination project with the destination's token.
 *   - Only differences are written: a setting that already matches is left alone, so a re-copy changes nothing.
 *   - No secret is ever sent. Supabase does not give secrets out (they come back null or masked), and a masked value written back
 *     would replace a real secret with garbage. Provider client secrets, SMTP password, hook secrets, SMS and captcha secrets are
 *     listed as "needs your secret" instead. The Data API JWT secret is never read into a write.
 *   - Surfaces are independent. A refused or rejected surface (token without the permission, a plan without the feature) is reported
 *     by its fixed reason word and never stops the others. Nothing here can fail the copy: the data was already verified.
 *   - Network restrictions go LAST, after everything else, so a restriction can never lock out a later step or the customer's check.
 *
 * Output is counts and fixed words only: no names, no values.
 */
import { api } from './edge-functions.mjs';

const REF_RE = /^[a-z0-9]{20}$/;
const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };

export const SURFACES = Object.freeze(['auth', 'sso', 'thirdParty', 'dataApi', 'postgres', 'pooler', 'ssl', 'storage', 'realtime', 'network']);
export const STATUSES = Object.freeze(['copied', 'same', 'partial', 'not_copied', 'none']);
export const REASONS = Object.freeze(['token_permission', 'plan', 'rejected', 'needs_secret', 'unavailable']);

/** Why a Management API call failed, as one fixed word. */
export function classify(error) {
  const status = error?.status;
  // Supabase answers 401 for an email setting that needs the customer's own mail server (and so the SMTP password, which is
  // never copied). That is the customer's secret to enter, not a token problem.
  if (error?.smtpRequired) return 'needs_secret';
  if (status === 401 || status === 403) return 'token_permission';
  if (status === 402) return 'plan';
  if (status === 400 || status === 409 || status === 422) return 'rejected';
  return 'unavailable';
}

const sortKeys = value => (Array.isArray(value) ? value.map(sortKeys)
  : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(key => [key, sortKeys(value[key])])) : value);
const same = (a, b) => JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));
const present = value => value !== undefined && value !== null;
/** When several things went wrong in one surface, the customer is told the most actionable one first. */
const PRIORITY = ['token_permission', 'plan', 'unavailable', 'rejected', 'needs_secret'];
export const worst = (a, b) => (!a ? b : !b ? a : PRIORITY.indexOf(a) <= PRIORITY.indexOf(b) ? a : b);
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

/** Keys of `source` that have a value and differ from `target`. */
export function changes(source, target, keys) {
  const out = {};
  for (const key of keys) {
    if (!present(source?.[key])) continue;
    if (!same(source[key], target?.[key])) out[key] = source[key];
  }
  return out;
}

const outcome = (changed, left, reason = null) => ({
  status: changed > 0 && left === 0 ? 'copied' : changed > 0 ? 'partial' : left > 0 ? 'not_copied' : 'same',
  changed, left, reason: left > 0 ? reason : null,
});
const none = () => ({ status: 'none', changed: 0, left: 0, reason: null });

// ---------------------------------------------------------------- Auth configuration

/** Keys that hold or stand for a secret: never sent. (Supabase returns them null or masked; writing that back would destroy the real one.) */
export const AUTH_SECRET_KEY = /(?:_secret|_secrets|_pass|_password|_auth_token|_api_key|_access_key)$/;
/** Test-only one-time codes and the Auth server's connection pool (sized for the source's compute) are never copied. */
const AUTH_SKIP_KEY = /^(?:sms_test_otp(?:_valid_until)?|db_max_pool_size(?:_unit)?)$|_redirect_uri$/;
/** Plain flags that look like a provider but are not one. */
const CORE_EXTERNAL = new Set(['email', 'phone', 'anonymous_users', 'web3_solana', 'web3_ethereum']);
/** The SMTP connection needs the password the customer re-enters; the sender name, address and rate are plain settings. */
const SMTP_NEEDS_SECRET = new Set(['smtp_host', 'smtp_port', 'smtp_user']);

export function authGroup(key) {
  // The email rate limit only exists with the project's own mail server: Supabase refuses it without one, so it travels with SMTP.
  if (/^smtp_/.test(key) || key === 'rate_limit_email_sent') return 'smtp';
  const provider = /^external_(.+?)_(?:enabled|client_id|url|email_optional|skip_nonce_check|additional_client_ids)$/.exec(key);
  if (provider && !CORE_EXTERNAL.has(provider[1])) return `provider:${provider[1]}`;
  if (/^hook_/.test(key)) return 'hooks';
  if (/^sms_/.test(key)) return 'sms';
  if (/^security_captcha_/.test(key)) return 'captcha';
  return 'core';
}

/** What to write to the destination's Auth config, grouped, plus how many settings are left for the customer. */
export function planAuth(source, target) {
  const groups = new Map();
  let leftForYou = 0;
  const keys = Object.keys(source || {}).filter(key => !AUTH_SECRET_KEY.test(key) && !AUTH_SKIP_KEY.test(key));
  const smtpCustom = present(source?.smtp_host) && source.smtp_host !== '';
  for (const key of keys) {
    const group = authGroup(key);
    if (group === 'smtp' && smtpCustom && SMTP_NEEDS_SECRET.has(key)) { if (present(source[key])) leftForYou++; continue; }
    if (!present(source[key]) || same(source[key], target?.[key])) continue;
    if (!groups.has(group)) groups.set(group, {});
    groups.get(group)[key] = source[key];
  }
  // Core first: the rest may depend on it, and a refusal there ends the surface.
  const ordered = [...groups.entries()].sort(([a], [b]) => (a === 'core' ? -1 : b === 'core' ? 1 : a < b ? -1 : 1));
  return { groups: ordered, leftForYou };
}

async function copyAuth(ctx) {
  const [source, target] = [await ctx.read('/config/auth'), await ctx.readTarget('/config/auth')];
  if (!isObject(source)) fail('settings_auth_unreadable');
  const { groups, leftForYou } = planAuth(source, target);
  let changed = 0, left = leftForYou, reason = leftForYou ? 'needs_secret' : null;
  // A provider, hook, SMS or captcha setting Supabase refuses without its secret is the customer's to finish.
  const why = (group, error) => { const w = classify(error); return w === 'rejected' && group !== 'core' ? 'needs_secret' : w; };
  for (const [group, patch] of groups) {
    const keys = Object.keys(patch);
    try { await ctx.write('PATCH', '/config/auth', patch); changed += keys.length; continue; } catch (error) {
      const w = why(group, error);
      if (keys.length === 1 || (w === 'token_permission' && !error?.smtpRequired)) {
        left += keys.length; reason = worst(reason, w);
        if (w === 'token_permission') break; // every further call would be refused the same way
        continue;
      }
    }
    // The group was refused: one setting at a time, so one setting Supabase will not take cannot hold back the rest (2026-11-24:
    // the email rate limit sank all eleven core settings).
    let stop = false;
    for (const key of keys) {
      try { await ctx.write('PATCH', '/config/auth', { [key]: patch[key] }); changed++; } catch (error) {
        left++;
        const w = why(group, error);
        reason = worst(reason, w);
        if (w === 'token_permission') { left += keys.length - keys.indexOf(key) - 1; stop = true; break; }
      }
    }
    if (stop) break;
  }
  return outcome(changed, left, reason);
}

// ---------------------------------------------------------------- SAML SSO and third-party (OIDC) providers

async function copySso(ctx) {
  const source = await ctx.read('/config/auth/sso/providers');
  const items = Array.isArray(source?.items) ? source.items : [];
  if (!items.length) return none();
  const target = await ctx.readTarget('/config/auth/sso/providers');
  // Already on the destination when its entity id, its metadata address or any of its domains is already registered there.
  const haveKeys = new Set();
  for (const item of Array.isArray(target?.items) ? target.items : []) {
    for (const key of [item?.saml?.entity_id, item?.saml?.metadata_url, ...(item?.domains || []).map(d => d?.domain)]) if (key) haveKeys.add(key);
  }
  let changed = 0, left = 0, reason = null;
  for (const item of items) {
    const saml = item?.saml;
    if (!saml || [saml.entity_id, saml.metadata_url, ...(item.domains || []).map(d => d?.domain)].some(key => key && haveKeys.has(key))) continue;
    const body = { type: 'saml', ...(saml.metadata_url ? { metadata_url: saml.metadata_url } : saml.metadata_xml ? { metadata_xml: saml.metadata_xml } : {}),
      domains: (item.domains || []).map(d => d?.domain).filter(Boolean),
      ...(isObject(saml.attribute_mapping) ? { attribute_mapping: saml.attribute_mapping } : {}), ...(saml.name_id_format ? { name_id_format: saml.name_id_format } : {}) };
    if (!body.metadata_url && !body.metadata_xml) { left++; reason = worst(reason, 'rejected'); continue; }
    try { await ctx.write('POST', '/config/auth/sso/providers', body); changed++; } catch (error) {
      left++; reason = worst(reason, classify(error));
      if (classify(error) === 'token_permission') break;
    }
  }
  return outcome(changed, left, reason);
}

async function copyThirdParty(ctx) {
  const source = await ctx.read('/config/auth/third-party-auth');
  const items = Array.isArray(source) ? source : [];
  if (!items.length) return none();
  const target = await ctx.readTarget('/config/auth/third-party-auth');
  const key = item => item?.oidc_issuer_url || item?.jwks_url || JSON.stringify(sortKeys(item?.custom_jwks ?? null));
  const have = new Set((Array.isArray(target) ? target : []).map(key));
  let changed = 0, left = 0, reason = null;
  for (const item of items) {
    if (have.has(key(item))) continue;
    const body = item.oidc_issuer_url ? { oidc_issuer_url: item.oidc_issuer_url } : item.jwks_url ? { jwks_url: item.jwks_url } : item.custom_jwks ? { custom_jwks: item.custom_jwks } : null;
    if (!body) { left++; reason = worst(reason, 'rejected'); continue; }
    try { await ctx.write('POST', '/config/auth/third-party-auth', body); changed++; } catch (error) {
      left++; reason = worst(reason, classify(error));
      if (classify(error) === 'token_permission') break;
    }
  }
  return outcome(changed, left, reason);
}

// ---------------------------------------------------------------- simple "read, diff, patch" surfaces

/** Data API: exposed schemas, row limit, extra search path and pool. The JWT secret in the same response is not a setting and is never read. */
export const DATA_API_KEYS = Object.freeze(['db_schema', 'max_rows', 'db_extra_search_path', 'db_pool', 'db_pool_acquisition_timeout', 'db_pool_max_lifetime', 'db_pool_max_idletime']);
/** Postgres configuration the API accepts, minus the restart flag (a copy never restarts the customer's database). */
export const POSTGRES_KEYS = Object.freeze(['effective_cache_size', 'logical_decoding_work_mem', 'pg_stat_statements.max', 'pg_net.batch_size', 'autovacuum_max_workers',
  'autovacuum_work_mem', 'cron.log_statement', 'log_autovacuum_min_duration', 'log_checkpoints', 'log_connections', 'log_disconnections', 'log_duration', 'log_lock_waits',
  'log_recovery_conflict_waits', 'log_replication_commands', 'log_startup_progress_interval', 'log_temp_files', 'maintenance_work_mem', 'track_activity_query_size',
  'max_connections', 'max_locks_per_transaction', 'max_logical_replication_workers', 'max_parallel_maintenance_workers', 'max_parallel_workers', 'max_parallel_workers_per_gather',
  'max_replication_slots', 'max_slot_wal_keep_size', 'max_standby_archive_delay', 'max_standby_streaming_delay', 'max_sync_workers_per_subscription', 'max_wal_size', 'max_wal_senders',
  'max_worker_processes', 'session_replication_role', 'shared_buffers', 'statement_timeout', 'track_commit_timestamp', 'wal_keep_size', 'wal_sender_timeout', 'work_mem',
  'checkpoint_timeout', 'hot_standby_feedback']);
/** Realtime limits and flags. `suspend` and the suspension timestamp are Supabase's own state, never copied. */
export const REALTIME_KEYS = Object.freeze(['private_only', 'connection_pool', 'postgres_changes_pool', 'max_concurrent_users', 'max_events_per_second', 'max_bytes_per_second',
  'max_channels_per_client', 'max_joins_per_second', 'max_presence_events_per_second', 'max_payload_size_in_kb', 'presence_enabled']);

const diffPatch = (path, keys, method = 'PATCH') => async ctx => {
  const [source, target] = [await ctx.read(path), await ctx.readTarget(path)];
  if (!isObject(source)) return none();
  const patch = changes(source, target, keys);
  const count = Object.keys(patch).length;
  if (!count) return Object.keys(source).length ? outcome(0, 0) : none();
  try { await ctx.write(method, path, patch); } catch (error) { return outcome(0, count, classify(error)); }
  return outcome(count, 0);
};

const copyDataApi = diffPatch('/postgrest', DATA_API_KEYS);
const copyPostgres = diffPatch('/config/database/postgres', POSTGRES_KEYS);
const copyRealtime = diffPatch('/config/realtime', REALTIME_KEYS);

async function copyPooler(ctx) {
  const primary = list => (Array.isArray(list) ? list.find(item => item?.database_type === 'PRIMARY') : null);
  const [source, target] = [primary(await ctx.read('/config/database/pooler')), primary(await ctx.readTarget('/config/database/pooler'))];
  if (!source) return none();
  const patch = changes(source, target, ['default_pool_size', 'pool_mode']);
  const count = Object.keys(patch).length;
  if (!count) return outcome(0, 0);
  try { await ctx.write('PATCH', '/config/database/pooler', patch); } catch (error) { return outcome(0, count, classify(error)); }
  return outcome(count, 0);
}

async function copySsl(ctx) {
  const [source, target] = [await ctx.read('/ssl-enforcement'), await ctx.readTarget('/ssl-enforcement')];
  const want = source?.currentConfig?.database;
  if (typeof want !== 'boolean') return none();
  if (want === target?.currentConfig?.database) return outcome(0, 0);
  try { await ctx.write('PUT', '/ssl-enforcement', { requestedConfig: { database: want } }); } catch (error) { return outcome(0, 1, classify(error)); }
  return outcome(1, 0);
}

/** Storage: the global size limit and each feature switch. A feature's limits ride along only when its switch differs (the API wants them together). */
export function planStorage(source, target) {
  const patch = {};
  if (present(source?.fileSizeLimit) && source.fileSizeLimit !== target?.fileSizeLimit) patch.fileSizeLimit = source.fileSizeLimit;
  const features = {};
  for (const [name, limits] of Object.entries({ imageTransformation: [], s3Protocol: [], purgeCache: [], icebergCatalog: ['maxNamespaces', 'maxTables', 'maxCatalogs'], vectorBuckets: ['maxBuckets', 'maxIndexes'] })) {
    const wanted = source?.features?.[name];
    if (!isObject(wanted) || typeof wanted.enabled !== 'boolean') continue;
    if (wanted.enabled === target?.features?.[name]?.enabled) continue;
    features[name] = { enabled: wanted.enabled, ...Object.fromEntries(limits.filter(limit => present(wanted[limit])).map(limit => [limit, wanted[limit]])) };
  }
  if (Object.keys(features).length) patch.features = features;
  return patch;
}

async function copyStorage(ctx) {
  const [source, target] = [await ctx.read('/config/storage'), await ctx.readTarget('/config/storage')];
  if (!isObject(source)) return none();
  const patch = planStorage(source, target);
  const count = (present(patch.fileSizeLimit) ? 1 : 0) + Object.keys(patch.features || {}).length;
  if (!count) return outcome(0, 0);
  try { await ctx.write('PATCH', '/config/storage', patch); } catch (error) { return outcome(0, count, classify(error)); }
  return outcome(count, 0);
}

/** Network restrictions, last of all. Only an allowed destination plan is touched, and only when the lists differ. */
async function copyNetwork(ctx) {
  const [source, target] = [await ctx.read('/network-restrictions'), await ctx.readTarget('/network-restrictions')];
  const list = value => (Array.isArray(value) ? [...value].sort() : []);
  const want = { dbAllowedCidrs: list(source?.config?.dbAllowedCidrs), dbAllowedCidrsV6: list(source?.config?.dbAllowedCidrsV6) };
  if (!want.dbAllowedCidrs.length && !want.dbAllowedCidrsV6.length) return none();
  if (same(want, { dbAllowedCidrs: list(target?.config?.dbAllowedCidrs), dbAllowedCidrsV6: list(target?.config?.dbAllowedCidrsV6) })) return outcome(0, 0);
  if (target?.entitlement !== 'allowed') return outcome(0, 1, 'plan');
  try { await ctx.write('POST', '/network-restrictions/apply', want); } catch (error) { return outcome(0, 1, classify(error)); }
  return outcome(1, 0);
}

const RUNNERS = Object.freeze({ auth: copyAuth, sso: copySso, thirdParty: copyThirdParty, dataApi: copyDataApi, postgres: copyPostgres, pooler: copyPooler,
  ssl: copySsl, storage: copyStorage, realtime: copyRealtime, network: copyNetwork });

/**
 * Copy every settings surface. `source` and `target` are { token, ref }. Never throws for a Management API refusal: each surface
 * reports its own fixed status and reason. Returns { surfaces, summary } (counts and words only).
 */
export async function copyProjectSettings({ source, target, fetchImpl = globalThis.fetch, surfaces = SURFACES }) {
  if (!REF_RE.test(source?.ref || '') || !REF_RE.test(target?.ref || '') || source.ref === target.ref) fail('invalid_project_ref');
  const ctx = {
    // The only calls that ever carry the source's token and ref: reads.
    read: path => api(fetchImpl, source.token, 'GET', `/v1/projects/${source.ref}${path}`, null, 'settings_read_source'),
    readTarget: path => api(fetchImpl, target.token, 'GET', `/v1/projects/${target.ref}${path}`, null, 'settings_read_target'),
    // Every write goes to the destination, with the destination's token.
    write: (method, path, body) => api(fetchImpl, target.token, method, `/v1/projects/${target.ref}${path}`, body, 'settings_write'),
  };
  const result = {};
  // The order of SURFACES is the order of work: network restrictions are last.
  for (const name of SURFACES.filter(s => surfaces.includes(s))) {
    try { result[name] = normalize(await RUNNERS[name](ctx)); } catch (error) {
      result[name] = { status: 'not_copied', changed: 0, left: 0, reason: classify(error) };
    }
  }
  return { surfaces: result, summary: summarize(result) };
}

const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : 0);
function normalize(value) {
  const status = STATUSES.includes(value?.status) ? value.status : 'not_copied';
  return { status, changed: count(value?.changed), left: count(value?.left), reason: REASONS.includes(value?.reason) ? value.reason : null };
}
export function summarize(surfaces) {
  const all = Object.values(surfaces || {});
  return { copied: all.filter(s => s.status === 'copied' || s.status === 'partial').length, same: all.filter(s => s.status === 'same').length,
    needsYou: all.filter(s => s.status === 'partial' || s.status === 'not_copied').length, none: all.filter(s => s.status === 'none').length };
}

/** The shape that may leave the copier: known surfaces, fixed statuses and reasons, counts. Anything else is dropped. */
export function publicSettings(value) {
  if (!value?.surfaces) return null;
  const surfaces = Object.fromEntries(SURFACES.filter(name => value.surfaces[name]).map(name => [name, normalize(value.surfaces[name])]));
  return { surfaces, summary: summarize(surfaces) };
}

// ---------------------------------------------------------------- Database Webhooks (before the restore)

/** True when the source has triggers that call Supabase's webhook function, so the restore needs that function on the destination. */
export const WEBHOOKS_USED_SQL = `/* pb:webhooks-used */ SELECT (EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace n ON n.oid = p.pronamespace`
  + ` WHERE NOT t.tgisinternal AND n.nspname = 'supabase_functions'))::text`;
/** True when the destination already has it. */
export const WEBHOOKS_READY_SQL = `/* pb:webhooks-ready */ SELECT (to_regprocedure('supabase_functions.http_request()') IS NOT NULL)::text`;

/**
 * Before the restore: a trigger that calls supabase_functions.http_request cannot be created on a project that has not switched
 * Database Webhooks on, and one such trigger would roll the whole copy back. Switch them on at the destination, only when the source
 * uses them and the destination lacks them. Returns 'not_needed' | 'already_on' | 'enabled'; a refusal throws with a fixed code.
 */
export async function prepareWebhooks({ sourceValue, targetValue, token, ref, fetchImpl = globalThis.fetch }) {
  if (!REF_RE.test(ref || '')) fail('invalid_project_ref');
  if ((await sourceValue(WEBHOOKS_USED_SQL)) !== 'true') return 'not_needed';
  if ((await targetValue(WEBHOOKS_READY_SQL)) === 'true') return 'already_on';
  await api(fetchImpl, token, 'POST', `/v1/projects/${ref}/database/webhooks/enable`, null, 'webhooks_enable');
  return 'enabled';
}
