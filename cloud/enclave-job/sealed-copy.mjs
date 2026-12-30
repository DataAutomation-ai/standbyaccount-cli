/**
 * Sealed copy (docs/SEALED-KEYS-PLAN.md, Design B): the customer's browser seals both projects' connection
 * strings and secret keys, the overwrite choice and the optional exclusion rules to this attested copier.
 * The control plane only relays the sealed box; it never sees any of it.
 *
 * Everything here runs inside the copier. Error codes never contain values.
 */
import { supabaseDbRef, supabaseEndpoint } from './job.mjs';
import { b2CapsuleVault } from './capsule-job.mjs';
import { checkSelfHost } from '../../src/lib/self-host.js';
import { CAPSULE_PASSPHRASE_MIN_LENGTH } from '../../utility/capsule-kdf.mjs';
import { MANAGED_SCHEMAS, parseSelection } from '../../src/lib/copy-selection.js';
import { RUNNER_OAUTH_STORAGE_PROVIDERS, validateAwsS3Credentials, validateCloudflareR2Credentials, validateGcsCredentials } from '../runner/storage-oauth.mjs';

export { LOG_NAMES, MANAGED_SCHEMAS, parseSelection, SELECTION_VERSION } from '../../src/lib/copy-selection.js';
export const COPY_ROUTES = Object.freeze(['direct', 'vault-only', 'vault-and-supabase', 'vault-to-supabase', 'capsule-restore']);
export const DUMP_MODES = Object.freeze(['full', 'schema-only', 'data-only']);
const REF_20_RE = /^[a-z0-9]{20}$/;
const MAX_VAULT_DESTINATIONS = 5;

const fail = code => { throw Object.assign(new Error(code), { code }); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const onlyKeys = (value, keys, code) => { if (Object.keys(value).some(k => !keys.includes(k))) fail(code); };

/** One side: { connectionString, secretKey } -> the engine endpoint { dbUrl, supabaseUrl, serviceRoleKey, ref }. */
export function sealedEndpoint(value, side) {
  const code = `invalid_${side}`;
  if (!isObject(value)) fail(code);
  onlyKeys(value, ['connectionString', 'secretKey'], code);
  const { connectionString, secretKey } = value;
  if (typeof connectionString !== 'string' || connectionString.length > 2048) fail(code);
  let db;
  try { db = new URL(connectionString.trim()); } catch { fail(code); }
  if (!db.password || /YOUR-PASSWORD/i.test(decodeURIComponent(db.password))) fail(`${side}_password_missing`);
  const ref = supabaseDbRef(db);
  if (!ref) fail(`${side}_not_supabase`);
  // Same checks as a control-plane endpoint (protocol, port, ref match, elevated key type).
  return supabaseEndpoint({ dbUrl: db.href, supabaseUrl: `https://${ref}.supabase.co/`, serviceRoleKey: typeof secretKey === 'string' ? secretKey.trim() : secretKey }, side);
}

/** Sign-in copy (docs/SIGNIN-INTO-RUNNER-PLAN.md). OAuth codes and PKCE verifiers: URL-safe text, bounded. RFC 7636 verifier: 43-128 unreserved characters. */
const CODE_RE = /^[A-Za-z0-9._~+/=-]{8,2048}$/;
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
/** A Supabase Personal Access Token (docs/FULL-PROJECT-COPY-PLAN.md): acts as the customer on the Management API. */
export const PAT_RE = /^sbp_[A-Za-z0-9_]{16,200}$/;
/** One side of a v2 box: { code, codeVerifier } or (destination only) { sameAs: 'source' }. */
export function parseSignInSide(value, side) {
  const code = `invalid_${side}_signin`;
  if (!isObject(value)) fail(code);
  if (side === 'target' && value.sameAs !== undefined) {
    onlyKeys(value, ['sameAs'], code);
    if (value.sameAs !== 'source') fail(code);
    return { sameAs: 'source' };
  }
  if (value.preExchanged !== undefined) {
    onlyKeys(value, ['preExchanged'], code);
    if (value.preExchanged !== true) fail(code);
    return { preExchanged: true };
  }
  if (value.pat !== undefined) {
    // A PAT instead of a live sign-in: same use inside the copier (database login, secret key, Edge Functions).
    onlyKeys(value, ['pat'], code);
    if (typeof value.pat !== 'string' || !PAT_RE.test(value.pat)) fail(code);
    return { pat: value.pat };
  }
  onlyKeys(value, ['code', 'codeVerifier'], code);
  if (typeof value.code !== 'string' || !CODE_RE.test(value.code)) fail(code);
  if (typeof value.codeVerifier !== 'string' || !VERIFIER_RE.test(value.codeVerifier)) fail(code);
  return { code: value.code, codeVerifier: value.codeVerifier };
}

/** The OAuth client the control plane put in the job secret (released only to this attested image). */
export function parseOAuthClient(value) {
  if (!isObject(value)) fail('invalid_options');
  onlyKeys(value, ['clientId', 'clientSecret', 'redirectUri'], 'invalid_options');
  const { clientId, clientSecret, redirectUri } = value;
  if (typeof clientId !== 'string' || !/^[A-Za-z0-9._-]{4,200}$/.test(clientId)) fail('invalid_options');
  if (typeof clientSecret !== 'string' || clientSecret.length < 8 || clientSecret.length > 512 || /\s/.test(clientSecret)) fail('invalid_options');
  let url;
  try { url = new URL(redirectUri); } catch { fail('invalid_options'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/oauth/supabase/callback') fail('invalid_options');
  return { clientId, clientSecret, redirectUri: url.href };
}

/**
 * Validates one vault destination entry sealed inside the confidential runner box.
 * Supports:
 *   - Top 4 OAuth storage providers: dropbox, google-drive, onedrive, box (PKCE code + verifier)
 *   - AWS S3: IAM access keys, temporary STS credentials, or OIDC Role ARN
 *   - Optional rclone remote spec (remote name + inline config sealed directly to the enclave)
 */
export function parseVaultDestination(entry) {
  if (!isObject(entry) || typeof entry.provider !== 'string') fail('invalid_vault_destination');
  const provider = entry.provider;
  if (provider === 'standby-s3') {
    onlyKeys(entry, ['provider'], 'invalid_vault_destination');
    return { provider: 'standby-s3' };
  }
  if (RUNNER_OAUTH_STORAGE_PROVIDERS.includes(provider)) {
    onlyKeys(entry, ['provider', 'code', 'codeVerifier', 'redirectUri', 'folder'], 'invalid_vault_destination');
    if (typeof entry.code !== 'string' || !CODE_RE.test(entry.code)) fail('invalid_vault_destination');
    if (typeof entry.codeVerifier !== 'string' || !VERIFIER_RE.test(entry.codeVerifier)) fail('invalid_vault_destination');
    let url;
    try { url = new URL(entry.redirectUri); } catch { fail('invalid_vault_destination'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== `/oauth/${provider}/callback`) {
      fail('invalid_vault_destination');
    }
    const folder = entry.folder ? String(entry.folder).trim().slice(0, 200) : '';
    if (folder.includes('..') || /[\u0000-\u001f]/.test(folder)) fail('invalid_vault_destination');
    return { provider, code: entry.code, codeVerifier: entry.codeVerifier, redirectUri: url.href, ...(folder ? { folder } : {}) };
  }
  if (provider === 's3') {
    onlyKeys(entry, ['provider', 'authMode', 'bucket', 'region', 'prefix', 'accessKeyId', 'secretAccessKey', 'sessionToken', 'roleArn'], 'invalid_vault_destination');
    try {
      return validateAwsS3Credentials(entry);
    } catch {
      fail('invalid_vault_destination');
    }
  }
  if (provider === 'r2') {
    onlyKeys(entry, ['provider', 'authMode', 'accountId', 'bucket', 'prefix', 'endpoint', 'accessKeyId', 'secretAccessKey', 'apiToken'], 'invalid_vault_destination');
    try {
      return validateCloudflareR2Credentials(entry);
    } catch {
      fail('invalid_vault_destination');
    }
  }
  if (provider === 'b2') {
    onlyKeys(entry, ['provider', 'region', 'bucket', 'accessKeyId', 'secretAccessKey'], 'invalid_vault_destination');
    try { b2CapsuleVault(entry); } catch { fail('invalid_vault_destination'); }
    return { ...entry };
  }
  if (provider === 'gcs') {
    onlyKeys(entry, ['provider', 'authMode', 'bucket', 'prefix', 'endpoint', 'accessKeyId', 'secretAccessKey', 'projectId', 'clientEmail', 'serviceAccountJson'], 'invalid_vault_destination');
    try {
      return validateGcsCredentials(entry);
    } catch {
      fail('invalid_vault_destination');
    }
  }
  if (provider === 'rclone') {
    onlyKeys(entry, ['provider', 'remote', 'configText'], 'invalid_vault_destination');
    const remote = String(entry.remote || '').trim();
    const configText = String(entry.configText || '').trim();
    if (!/^[A-Za-z0-9_-]{1,64}:[A-Za-z0-9_./-]{0,200}$/.test(remote) || remote.includes('..')) fail('invalid_vault_destination');
    if (!configText || configText.length > 16 * 1024) fail('invalid_vault_destination');
    return { provider: 'rclone', remote, configText };
  }
  fail('invalid_vault_destination');
}

/** Validates the multi-destination list (bounded to MAX_VAULT_DESTINATIONS). */
export function parseVaultDestinations(raw) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_VAULT_DESTINATIONS) fail('invalid_vault_destination');
  return raw.map(parseVaultDestination);
}

/** Validates the opt-in blind destination scrub confirmation: requires exact 20-char target ref. */
export function parseScrubTarget(raw) {
  if (raw === undefined || raw === null || raw === false) return null;
  if (!isObject(raw)) fail('invalid_scrub_target');
  onlyKeys(raw, ['confirmTarget'], 'invalid_scrub_target');
  const confirmTarget = typeof raw.confirmTarget === 'string' ? raw.confirmTarget.trim().toLowerCase() : '';
  if (!REF_20_RE.test(confirmTarget)) fail('invalid_scrub_target');
  return { confirmTarget };
}

/** The sealed box's content, strictly checked. */
export function parseSealedCopy(secrets) {
  if (!isObject(secrets)) fail('invalid_sealed_copy');
  onlyKeys(secrets, [
    'v', 'source', 'target', 'sourceRef', 'targetRef', 'allowOverwrite', 'onlyChanged', 'selection', 'keepSignIn', 'pick', 'confirm', 'secretValues',
    'route', 'vaultDestinations', 'toleratePartialFailure', 'scrubTarget', 'dumpMode', 'dumpTimeoutMin', 'emailCertificate', 'autoExtensions', 'capsulePassword', 'restoreCapsule', 'restoreDrill', 'selfHost',
  ], 'invalid_sealed_copy');
  if (secrets.v !== 1 && secrets.v !== 2) fail('invalid_sealed_copy');
  // Multi-route write paths: direct (default), vault-only (no secondary Supabase), vault-to-supabase (two-stage), or capsule-restore.
  const route = secrets.route === undefined ? 'direct' : secrets.route;
  if (!COPY_ROUTES.includes(route)) fail('invalid_sealed_copy');
  const vaultDestinations = parseVaultDestinations(secrets.vaultDestinations);
  if ((route === 'vault-only' || route === 'vault-to-supabase' || route === 'capsule-restore') && vaultDestinations.length === 0) fail('vault_destination_required');
  if (secrets.restoreCapsule !== undefined && (route !== 'capsule-restore' || typeof secrets.restoreCapsule !== 'string' || !secrets.restoreCapsule.trim() || secrets.restoreCapsule.length > 256)) fail('invalid_sealed_copy');
  const restoreCapsule = route === 'capsule-restore' ? (secrets.restoreCapsule ? secrets.restoreCapsule.trim() : 'most-recent') : undefined;
  // Capsule password (owner 2026-11-27): only with a capsule route, a string, at least the product minimum. Its text is never put in an error.
  if (secrets.capsulePassword !== undefined && (route === 'direct' || typeof secrets.capsulePassword !== 'string' || secrets.capsulePassword.length > 1024)) fail('invalid_sealed_copy');
  if (route !== 'direct') { if (typeof secrets.capsulePassword !== 'string' || secrets.capsulePassword.length < CAPSULE_PASSPHRASE_MIN_LENGTH) fail('capsule_password_required'); }
  if (secrets.toleratePartialFailure !== undefined && typeof secrets.toleratePartialFailure !== 'boolean') fail('invalid_sealed_copy');
  const toleratePartialFailure = secrets.toleratePartialFailure === true;
  const scrubTarget = parseScrubTarget(secrets.scrubTarget);
  const dumpMode = secrets.dumpMode === undefined ? 'full' : secrets.dumpMode;
  if (!DUMP_MODES.includes(dumpMode)) fail('invalid_sealed_copy');
  if (secrets.dumpTimeoutMin !== undefined && (typeof secrets.dumpTimeoutMin !== 'number' || !Number.isFinite(secrets.dumpTimeoutMin) || secrets.dumpTimeoutMin < 2 || secrets.dumpTimeoutMin > 30)) fail('invalid_sealed_copy');
  const dumpTimeoutMin = secrets.dumpTimeoutMin !== undefined ? Math.round(secrets.dumpTimeoutMin) : undefined;
  // Data only cannot work in a sealed copy: a first copy goes into an empty destination (no tables to load rows into), and an
  // update clears the destination first. Refused here, before anything is read or written, instead of running some other mode.
  if (dumpMode === 'data-only' || parseSelection(secrets.selection).dumpMode === 'data-only') fail('data_only_not_available');
  if (secrets.emailCertificate !== undefined && typeof secrets.emailCertificate !== 'boolean') fail('invalid_sealed_copy');
  const emailCertificate = secrets.emailCertificate === true;
  // In-enclave Postgres 17 Restore Drill (owner 2026-12-26): default ON for Create Capsule Only (`vault-only`), opt-in otherwise.
  if (secrets.restoreDrill !== undefined && typeof secrets.restoreDrill !== 'boolean') fail('invalid_sealed_copy');
  const restoreDrill = secrets.restoreDrill === undefined ? route === 'vault-only' : secrets.restoreDrill === true;
  // "Auto-Enable Required Database Extensions in Destination" (owner 2026-11-24): the customer's sealed choice, on by default on the page.
  if (secrets.autoExtensions !== undefined && typeof secrets.autoExtensions !== 'boolean') fail('invalid_sealed_copy');
  // Object picker (docs/OBJECT-PICKER-PLAN.md): the customer picks inside this copier instead of sending rules.
  if (secrets.pick !== undefined && (typeof secrets.pick !== 'boolean' || (secrets.pick && secrets.selection !== undefined))) fail('invalid_sealed_copy');
  const pick = secrets.pick === true;
  // Full project copy (docs/FULL-PROJECT-COPY-PLAN.md): check access + the customer's tick-box checklist before any
  // write. Needs the copier's own tokens, so sign-in/PAT boxes (v2) only.
  if (secrets.confirm !== undefined && (typeof secrets.confirm !== 'boolean' || (secrets.confirm && secrets.v !== 2))) fail('invalid_sealed_copy');
  const confirm = secrets.confirm === true;
  // Opt-in: also copy Edge Function secret VALUES (a temporary read-only helper function in the source). The customer's own
  // sealed choice; needs the copier's own tokens like the checklist does, so v2 with confirm only.
  if (secrets.secretValues !== undefined && (typeof secrets.secretValues !== 'boolean' || (secrets.secretValues && (secrets.v !== 2 || !confirm)))) fail('invalid_sealed_copy');
  if (secrets.allowOverwrite !== undefined && typeof secrets.allowOverwrite !== 'boolean') fail('invalid_sealed_copy');
  // The customer's choice: when replacing, skip Storage files the destination already has unchanged.
  if (secrets.onlyChanged !== undefined && typeof secrets.onlyChanged !== 'boolean') fail('invalid_sealed_copy');
  const onlyChanged = secrets.onlyChanged === true;
  // Scheduled copies (docs/SCHEDULER-PLAN.md): the customer's own consent, sealed, to keep the sign-ins in a sealed
  // bundle after a Match. The control plane alone can never make a copier keep them. Sign-in copies only.
  if (secrets.keepSignIn !== undefined && (typeof secrets.keepSignIn !== 'boolean' || secrets.v !== 2)) fail('invalid_sealed_copy');
  if (secrets.sourceRef !== undefined && (typeof secrets.sourceRef !== 'string' || !REF_20_RE.test(secrets.sourceRef))) fail('invalid_sealed_copy');
  if (secrets.targetRef !== undefined && (typeof secrets.targetRef !== 'string' || !REF_20_RE.test(secrets.targetRef))) fail('invalid_sealed_copy');
  const extra = {
    ...(secrets.sourceRef ? { sourceRef: secrets.sourceRef } : {}),
    ...(secrets.targetRef ? { targetRef: secrets.targetRef } : {}),
    ...(route !== 'direct' ? { route } : {}),
    ...(vaultDestinations.length ? { vaultDestinations } : {}),
    ...(route !== 'direct' ? { capsulePassword: secrets.capsulePassword } : {}),
    ...(toleratePartialFailure ? { toleratePartialFailure: true } : {}),
    ...(scrubTarget ? { scrubTarget } : {}),
    ...(dumpMode !== 'full' ? { dumpMode } : {}),
    ...(dumpTimeoutMin !== undefined ? { dumpTimeoutMin } : {}),
    ...(restoreCapsule ? { restoreCapsule } : {}),
    ...(emailCertificate ? { emailCertificate: true } : {}),
    ...(restoreDrill ? { restoreDrill: true } : {}),
    ...(secrets.autoExtensions === true ? { autoExtensions: true } : {}),
  };
  // Self-hosted destination: the runner creates the server itself, so there is no destination sign-in and nothing to overwrite.
  if (secrets.selfHost !== undefined) {
    const checked = checkSelfHost(secrets.selfHost);
    if (!checked.ok || secrets.v !== 2 || !['direct', 'vault-to-supabase'].includes(route)) fail('invalid_selfhost');
    if (secrets.target !== undefined || confirm || secrets.secretValues === true || secrets.allowOverwrite === true || scrubTarget) fail('invalid_selfhost');
    if (secrets.targetRef !== undefined && secrets.targetRef !== checked.value.ref) fail('sealed_project_mismatch');
    return { signIn: { source: parseSignInSide(secrets.source, 'source'), target: null }, selfHost: checked.value, allowOverwrite: false, onlyChanged,
      selection: parseSelection(secrets.selection), keepSignIn: secrets.keepSignIn === true, rawSelection: secrets.selection ?? null, pick, confirm: false, secretValues: false, ...extra };
  }
  // v2: live Supabase sign-ins (one-time code + PKCE verifier per side), finished inside the copier.
  if (secrets.v === 2) {
    const sourceSignIn = route === 'capsule-restore' && !secrets.source ? null : parseSignInSide(secrets.source, 'source');
    const targetSignIn = route === 'vault-only' && !secrets.target ? null : parseSignInSide(secrets.target, 'target');
    return {
      signIn: { source: sourceSignIn, target: targetSignIn },
      allowOverwrite: secrets.allowOverwrite === true, onlyChanged, selection: parseSelection(secrets.selection),
      keepSignIn: secrets.keepSignIn === true, rawSelection: secrets.selection ?? null, pick, confirm,
      secretValues: secrets.secretValues === true, ...extra,
    };
  }
  const source = route === 'capsule-restore' && !secrets.source ? null : sealedEndpoint(secrets.source, 'source');
  const target = route === 'vault-only' && !secrets.target ? null : sealedEndpoint(secrets.target, 'target');
  if (source && target && source.ref === target.ref) fail('target_is_source');
  if (source && scrubTarget && scrubTarget.confirmTarget === source.ref) fail('scrub_target_is_source');
  return { source, target, allowOverwrite: secrets.allowOverwrite === true, onlyChanged, selection: parseSelection(secrets.selection), pick, ...extra };
}

/**
 * Turn the rules into engine options, using the source's real lists (read inside the copier):
 *   sourceTables: ["schema.name", ...] (every table the copy would carry, incl. pgmq.a_* and auth.audit_log_entries)
 *   sourceBuckets: ["id", ...]
 * "only": "objects" needs an engine switch that does not exist yet: refused before anything is read or written.
 */
export function resolveSelection(selection, { sourceTables, sourceBuckets }) {
  if (selection.only === 'objects') fail('only_objects_not_available');
  const expand = rules => {
    const out = new Set();
    for (const rule of rules || []) {
      const [schema, name] = rule.split('.');
      for (const table of sourceTables) {
        const [s, n] = table.split('.');
        if (s === schema && (name === '*' || n === name)) out.add(table);
      }
    }
    return out;
  };
  const excludeTables = expand(selection.tables);
  const excludeTableData = expand(selection.tableData);
  for (const t of excludeTables) excludeTableData.delete(t);
  if (selection.logs.includes('signInHistory') && sourceTables.includes('auth.audit_log_entries')) excludeTables.add('auth.audit_log_entries');
  if (selection.logs.includes('queueArchives')) for (const table of sourceTables) if (/^pgmq\.a_[a-z0-9_]{1,60}$/.test(table)) excludeTables.add(table);
  const excludeBuckets = selection.only === 'tables' ? [...sourceBuckets] : selection.buckets.filter(id => sourceBuckets.includes(id));
  const excludeObjects = selection.only === 'tables' ? [] : selection.files.filter(path => !excludeBuckets.includes(path.slice(0, path.indexOf('/'))));
  return {
    excludeTables: [...excludeTables].sort(),
    ...(excludeTableData.size ? { excludeTableData: [...excludeTableData].sort() } : {}),
    ...(selection.dumpMode && selection.dumpMode !== 'full' ? { dumpMode: selection.dumpMode } : {}),
    excludeBuckets,
    excludeObjects,
  };
}

/** Read-only query (psql on the source) for resolveSelection: one JSON value. */
export const SOURCE_LISTS_SQL = `select json_build_object(
  'tables', coalesce((select json_agg(n.nspname || '.' || c.relname order by n.nspname, c.relname) from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p') and not c.relispartition and n.nspname not like 'pg\\_%' and n.nspname <> 'information_schema'), '[]'::json),
  'buckets', coalesce((select json_agg(id order by id) from storage.buckets), '[]'::json))::text`;

/**
 * Object picker: read-only inventory of the source (psql on the source), one JSON value for buildInventory
 * (src/lib/object-picker.js). Sizes only: row estimates from the planner, bytes from the catalog and Storage metadata.
 * Supabase's own schemas are left out (always copied); the two log options are reported by size.
 */
export const SOURCE_INVENTORY_SQL = `select json_build_object(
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

/**
 * Read-only blank check of the destination (psql on the target), run before anything is written when the customer
 * did not allow an overwrite: customer relations, sign-in users, buckets and files. One JSON value.
 */
export const TARGET_BLANK_SQL = `select json_build_object(
  'relations', (select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p','v','m','f') and n.nspname not like 'pg\\_%'
      and n.nspname <> all (array[${[...MANAGED_SCHEMAS].map(s => `'${s}'`).join(',')}])),
  'users', (select count(*) from auth.users),
  'buckets', (select count(*) from storage.buckets),
  'objects', (select count(*) from storage.objects),
  'marker', (select shobj_description(d.oid, 'pg_database') from pg_database d where d.datname = current_database()))::text`;

/**
 * A reminder of which project the destination is (owner rule 2026-11-23): its first two table names and first two file
 * names, read-only. Sealed to the customer's own browser tab with the checklist; never logged, never sent to PortaBase.
 */
export const TARGET_PEEK_SQL = `select json_build_object(
  'tables', coalesce((select json_agg(t.name) from (select n.nspname || '.' || c.relname as name from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p') and not c.relispartition and n.nspname not like 'pg\\_%'
      and n.nspname <> all (array[${[...MANAGED_SCHEMAS].map(s => `'${s}'`).join(',')}]) order by 1 limit 2) t), '[]'::json),
  'objects', coalesce((select json_agg(o.name) from (select bucket_id || '/' || name as name from storage.objects order by bucket_id, name limit 2) o), '[]'::json))::text`;

/** Size of the source database in bytes (read-only), to say whether it fits in the destination. */
export const SOURCE_SIZE_SQL = 'select pg_database_size(current_database())::text';

/**
 * The destination part of the checklist report (src/lib/full-copy-confirm.js parseDestination), from what was read.
 *   counts: TARGET_BLANK_SQL's answer; peek: TARGET_PEEK_SQL's answer or null; cap: fetchDestinationCapacity's answer or null;
 *   sourceBytes: SOURCE_SIZE_SQL's answer or null; blocks: destinationBlocks(cap, size) or null when not worked out.
 * Auto-growth: an explicit 0 is off; a positive number is on; a setting that was read and holds no number is Supabase's own default
 * growth, which is on (seen on the live portabase.dev project 2026-11-23: growth_percent null on a Pro plan); a setting that could not
 * be read at all is "could not be read" (null). The Free plan disk never grows.
 * fits: false only on a clear shortfall; null when the plan or the disk could not be read.
 */
export function destinationReport({ counts, peek = null, cap = null, sourceBytes = null, blocks = null, sourceRef = null }) {
  const n = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
  const names = list => (Array.isArray(list) ? list.filter(v => typeof v === 'string' && v.length >= 1 && v.length <= 300 && !/[\u0000-\u001f\u007f]/.test(v)).slice(0, 2) : []);
  const gb = bytes => (typeof bytes === 'number' && Number.isFinite(bytes) && bytes >= 0 ? Math.round((bytes / 1e9) * 100) / 100 : null);
  const growth = cap?.autoscale?.growthPercent;
  const autoGrow = cap?.plan === 'free' ? false : typeof growth === 'number' ? growth > 0 : cap?.plan && cap?.autoscale ? true : null;
  const SHORT = ['destination_disk_short', 'destination_autoscale_ceiling', 'destination_free_limit'];
  const fits = !Array.isArray(blocks) ? null : blocks.some(code => SHORT.includes(code)) ? false : blocks.length === 0 ? true : null;
  // earlierCopy: not empty, and labelled as a PortaBase copy of this same source -> an incremental update, no typed words.
  const blank = targetIsBlank(counts);
  const earlierCopy = !blank && Boolean(sourceRef) && markerSource(counts?.marker) === sourceRef;
  return {
    holds: { tables: n(counts?.relations), users: n(counts?.users), buckets: n(counts?.buckets), files: n(counts?.objects) },
    firstTables: names(peek?.tables), firstObjects: names(peek?.objects),
    disk: { sizeGb: typeof cap?.diskSizeGb === 'number' && cap.diskSizeGb >= 0 ? cap.diskSizeGb : null, freeGb: gb(cap?.diskAvailBytes), autoGrow, sourceGb: gb(sourceBytes), fits },
    overrideNeeded: !blank && !earlierCopy, earlierCopy,
  };
}

/** True only when every count reads as zero; anything unreadable counts as not blank. */
export function targetIsBlank(counts) {
  return ['relations', 'users', 'buckets', 'objects'].every(key => Number.isSafeInteger(counts?.[key]) && counts[key] === 0);
}

/**
 * The label a PortaBase copy leaves on the destination database (a database comment, written in the same transaction
 * as the database load). Owner rule 2026-11-10: the first copy needs an EMPTY destination; later copies may replace
 * the destination only when it carries this label for the SAME source project.
 */
export const copyMarker = sourceRef => {
  if (typeof sourceRef !== 'string' || !/^[a-z0-9]{20}$/.test(sourceRef)) fail('invalid_source');
  return `portabase-copy v1 source=${sourceRef}`;
};

/** The source project ref a destination's label names, or null when it has no PortaBase label. */
export function markerSource(comment) {
  const match = /^portabase-copy v1 source=([a-z0-9]{20})$/.exec(typeof comment === 'string' ? comment : '');
  return match ? match[1] : null;
}

/**
 * May this copy write into the destination? Read-only, before anything is written.
 *   blank -> yes (first copy)
 *   not blank + confirmed blind scrub (scrubConfirmRef === targetRef && targetRef !== sourceRef) -> 'scrub'
 *   not blank + `typed` (the copier can show the destination and ask in the sealed window) -> 'override-ask': the customer
 *     must type "allow override space <destination ID>" there; whatever the destination holds, labelled or not (owner rule 2026-11-23).
 *   not blank -> only with "allow overwrite" AND the PortaBase label for this same source; otherwise refused.
 */
export function assertTargetWritable(counts, { sourceRef, targetRef = null, allowOverwrite, scrubConfirmRef = null, ask = false, typed = false }) {
  if (targetIsBlank(counts)) return 'blank';
  if (scrubConfirmRef) {
    if (!targetRef || scrubConfirmRef !== targetRef) fail('scrub_target_confirmation_mismatch');
    if (targetRef === sourceRef) fail('scrub_target_is_source');
    return 'scrub';
  }
  if (ask && typed) {
    if (!targetRef || targetRef === sourceRef) fail('target_is_source');
    // An earlier PortaBase copy of this same source (its label names this source): an incremental update, asked with the
    // update tick box in the sealed window. Not the typed "clear everything" words (owner, 2026-11-24).
    if (markerSource(counts?.marker) === sourceRef) return 'update-ask';
    return 'override-ask';
  }
  if (markerSource(counts?.marker) !== sourceRef) fail('target_not_portabase_copy');
  // With the checklist step (token copies) the customer is asked in the sealed window instead of being turned away: nothing
  // is written until they confirm there.
  if (!allowOverwrite) { if (ask) return 'update-ask'; fail('target_not_blank'); }
  return 'update';
}

/**
 * Live zero-knowledge destination preflight probe executed inside the attested runner while
 * the GUI is open: checks live destination free space / compute / autoscale AND whether the
 * destination is blank or already a Portabase copy of `sourceRef` ready for incremental updates.
 * Returns only numeric metrics and fixed check statuses — never table names, row data, or tokens.
 */
export async function runSealedPreflightProbe({
  route = 'direct',
  sourceRef = null,
  targetRef = null,
  targetToken = null,
  source = {},
  scrubDestination = false,
  toleratePartialFailure = false,
  vaultChecks = [],
  fetchImpl = globalThis.fetch,
  readBlankCounts = null,
} = {}) {
  const { fetchDestinationCapacity, evaluateFailEarlyPreflight } = await import('../../netlify/shared/destination-capacity.mjs');
  const needsTarget = route === 'direct' || route === 'vault-to-supabase';
  const [destinationCap, destinationCounts] = needsTarget
    ? await Promise.all([
      targetToken && targetRef ? fetchDestinationCapacity({ token: targetToken, projectRef: targetRef, fetchImpl }).catch(() => null) : Promise.resolve(null),
      typeof readBlankCounts === 'function' ? Promise.resolve().then(() => readBlankCounts()).catch(() => null) : Promise.resolve(null),
    ])
    : [null, null];
  return evaluateFailEarlyPreflight({
    route,
    source,
    sourceRef,
    destinationCap,
    destinationCounts,
    destinationBlank: destinationCounts ? targetIsBlank(destinationCounts) : null,
    scrubDestination,
    vaultChecks,
    toleratePartialFailure,
  });
}
