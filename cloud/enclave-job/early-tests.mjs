/**
 * The early tests of a sealed copy, one by one (owner, 2026-11-23: "clearly mark the beginning of the test phase and show
 * each test checking off or failing", and "it is completely unclear what failed and what they can do").
 *
 * The copier runs these before it writes anything. Each one is reported as it starts and as it ends, through the same
 * progress events the copy already uses, and the whole list goes again in the finish report. Everything in a report is a
 * fixed word or a number: a test id, a status, a read's step word and HTTP status, counts of what the destination holds.
 * Never a table name, a URL, a key or a message.
 *
 * Imports only the list of sign-in reads, so the site's status endpoint and the page can use it too.
 */
import { PREFLIGHT_READS, PREFLIGHT_STEPS } from './signin-preflight.mjs';
import { sanitizeCapacityMetrics, sanitizeParamAdjustments } from './dest-params.mjs';

/** The tests, in the order they run. */
export const EARLY_TESTS = Object.freeze([
  { id: 'package', label: 'Your sealed package was opened inside the runner' },
  { id: 'source_signin', label: 'Source project: Supabase lets the runner in' },
  { id: 'target_signin', label: 'Destination project: Supabase lets the runner in' },
  { id: 'destination', label: 'Destination checked: empty, or what it holds is shown to you first' },
  { id: 'dest_capacity', label: 'Destination storage & disk capacity: enough room for your database and Storage files' },
  { id: 'dest_params', label: 'Destination Postgres parameters: transaction memory & timeouts checked and tuned if required' },
  { id: 'vector', label: 'Supabase Vector: vector data in the source, pgvector turned on in the destination' },
  { id: 'extensions', label: 'Extension Match: the destination has the source’s extensions turned on (recommended: always the same)' },
  // Storage capsules (owner 2026-11-24): the customer's cloud storage accepts the sign-in or keys, before anything is written.
  { id: 'storage', label: 'Cloud storage: your capsule storage accepts the sign-in' },
  { id: 'access', label: 'Edge Functions and secret names can be read on both projects' },
  { id: 'tool', label: 'The copy tool accepts your sign-in' },
]);
export const EARLY_TEST_IDS = Object.freeze(EARLY_TESTS.map(t => t.id));
export const TEST_STATUSES = Object.freeze(['pending', 'running', 'pass', 'fail', 'skipped']);

const WORD_RE = /^[a-z0-9_]{1,64}$/;
const MESSAGE_RE = /^[A-Za-z0-9 .,:;'’()/_-]{3,160}$/;
const COUNT_KEYS = ['tables', 'users', 'buckets', 'files'];
/** A refusal: Supabase answered "not signed in", "not allowed" or "no such project for you" (same set as signin-preflight.mjs). */
const REFUSED = new Set([401, 403, 404]);

const count = v => (Number.isSafeInteger(v) && v >= 0 && v <= 1e9 ? v : null);

function cleanItems(items) {
  if (!Array.isArray(items)) return undefined;
  const out = items.slice(0, 12).filter(i => i && PREFLIGHT_STEPS.includes(i.step) && Number.isInteger(i.http) && i.http >= 0 && i.http <= 599)
    .map(i => ({ step: i.step, http: i.http, ok: i.ok === true, ...(i.optional === true ? { optional: true } : {}), ...(i.unverified === true ? { unverified: true } : {}),
      ...(['json', 'html', 'other', 'none'].includes(i.kind) ? { kind: i.kind } : {}),
      ...(typeof i.message === 'string' && MESSAGE_RE.test(i.message) ? { message: i.message } : {}) }));
  return out.length ? out : undefined;
}

function cleanCounts(c) {
  if (!c || typeof c !== 'object') return undefined;
  const out = {};
  for (const key of COUNT_KEYS) { const n = count(c[key]); if (n !== null) out[key] = n; }
  return Object.keys(out).length ? out : undefined;
}

/** One test as it goes on the wire and back to the page: only the known fixed shape. null when it is not a known test. */
export function publicTest(t) {
  if (!t || typeof t !== 'object' || !EARLY_TEST_IDS.includes(t.id) || !TEST_STATUSES.includes(t.status)) return null;
  const items = cleanItems(t.items), counts = cleanCounts(t.counts);
  return {
    id: t.id, status: t.status,
    ...(typeof t.code === 'string' && WORD_RE.test(t.code) ? { code: t.code } : {}),
    ...(t.via === 'signin' || t.via === 'token' ? { via: t.via } : {}),
    ...(Number.isInteger(t.http) && t.http >= 100 && t.http <= 599 ? { http: t.http } : {}),
    ...(typeof t.step === 'string' && PREFLIGHT_STEPS.includes(t.step) ? { step: t.step } : {}),
    ...(items ? { items } : {}), ...(counts ? { counts } : {}),
    // Extension Match: which extensions to turn on (extension names, never customer data), at most 20.
    ...(t.id === 'extensions' && Array.isArray(t.names) && t.names.length && t.names.length <= 20 && t.names.every(n => typeof n === 'string' && /^[a-z0-9_-]{1,63}$/.test(n))
      ? { names: [...t.names] } : {}),
    // Destination storage & disk capacity metrics (numbers and plan word only, never customer data).
    ...(t.id === 'dest_capacity' && sanitizeCapacityMetrics(t.capacity) ? { capacity: sanitizeCapacityMetrics(t.capacity) } : {}),
    // Destination Postgres parameter adjustments (fixed parameter names & numbers only, never customer data).
    ...(t.id === 'dest_params' && sanitizeParamAdjustments(t.params) ? { params: sanitizeParamAdjustments(t.params) } : {}),
  };
}

/**
 * The tests as reported: every known test once, in order. A test the copier did not mention is 'pending'. null when the
 * value holds no known test at all (an older copier sends none).
 */
export function publicEarlyTests(value) {
  if (!Array.isArray(value) || !value.length) return null;
  const byId = new Map(value.map(publicTest).filter(Boolean).map(t => [t.id, t]));
  if (!byId.size) return null;
  // A copier image older than a test never reports it: once a later test has been reported, such a test is 'skipped', not
  // waiting for ever. Only for tests added after copiers were already published (the Vector check, 2026-11-24).
  const order = EARLY_TESTS.map(t => t.id);
  const laterSeen = id => order.slice(order.indexOf(id) + 1).some(later => byId.has(later));
  return EARLY_TESTS.map(({ id }) => byId.get(id) || { id, status: LATE_TESTS.has(id) && laterSeen(id) ? 'skipped' : 'pending' });
}
const LATE_TESTS = new Set(['dest_capacity', 'dest_params', 'vector', 'extensions', 'storage']);

/**
 * Extension Match (owner 2026-11-24: "destination should always match source for activated extensions"; an extension that is empty
 * today may hold data on the next copy). Not compared: tools nothing can depend on, extensions the copier turns on itself, Supabase's
 * own set (on in every project), and vector (its own check above). Versions are never compared: Supabase sets them per project.
 */
export const EXTENSION_TOOLS = Object.freeze(['pg_stat_statements', 'pg_prewarm', 'pgrowlocks', 'pg_walinspect', 'pg_repack', 'hypopg', 'sslinfo',
  'tsm_system_time', 'pgstattuple', 'pg_buffercache', 'pg_freespacemap', 'pageinspect', 'pg_visibility', 'pgaudit', 'index_advisor', 'plpgsql_check']);
export const EXTENSIONS_NOT_COMPARED = new Set([...EXTENSION_TOOLS, 'plpgsql', 'supabase_vault', 'pgsodium', 'pg_graphql', 'pg_cron', 'pg_net', 'pgmq', 'vector']);
const EXT_NAME_RE = /^[a-z0-9_-]{1,63}$/;
export const MAX_EXTENSION_NAMES = 20;

/**
 * source: [{ name, used }] (used: something outside the extension depends on it); target: { installed: [names], available: [names] }.
 * Used and off (or not offered) in the destination: fail. On but unused and off in the destination: a yellow recommendation.
 */
export function extensionsVerdict({ source, target }, { autoEnable = false } = {}) {
  const installed = new Set(target.installed), available = new Set(target.available);
  const compared = source.filter(e => !EXTENSIONS_NOT_COMPARED.has(e.name) && !installed.has(e.name));
  const usedMissing = compared.filter(e => e.used);
  const sort = list => list.map(e => e.name).sort().slice(0, MAX_EXTENSION_NAMES);
  const unavailable = usedMissing.filter(e => !available.has(e.name));
  if (unavailable.length) return { status: 'fail', code: 'extensions_unavailable', names: sort(unavailable) };
  // "Auto-Enable Required Database Extensions in Destination" (owner mockup 2026-11-24, on by default): every extension on in the source
  // and off in the destination that the destination offers is turned on as the first write, so the copy can succeed. Nothing here writes.
  const offered = compared.filter(e => available.has(e.name));
  if (autoEnable && offered.length) {
    return { status: 'pass', code: 'extensions_will_enable', names: sort(offered),
      enable: offered.sort((a, b) => a.name.localeCompare(b.name)).map(e => ({ name: e.name, schema: enableSchema(e.schema) })) };
  }
  if (usedMissing.length) return { status: 'fail', code: 'extensions_missing', names: sort(usedMissing) };
  const unused = compared.filter(e => !e.used);
  if (unused.length) return { status: 'pass', code: 'extensions_recommended', names: sort(unused) };
  return { status: 'pass', code: 'extensions_match' };
}

/** Source, read-only: every extension, and whether anything outside extensions depends on it (a column type, index, default, trigger, view). */
export const EXTENSIONS_SOURCE_SQL = `select coalesce(json_agg(json_build_object('name', e.extname, 'schema', (select nspname from pg_namespace where oid = e.extnamespace), 'used', exists (
  select 1 from pg_depend m join pg_depend d on d.refclassid = m.classid and d.refobjid = m.objid
  where m.refclassid = 'pg_extension'::regclass and m.refobjid = e.oid and m.deptype = 'e' and d.deptype in ('n', 'a')
    and not exists (select 1 from pg_depend x where x.classid = d.classid and x.objid = d.objid and x.deptype = 'e'))) order by e.extname), '[]'::json)::text
from pg_extension e`;
/** Destination, read-only: extensions turned on, and every extension its Postgres offers. */
export const EXTENSIONS_TARGET_SQL = `select json_build_object('installed', (select coalesce(json_agg(extname), '[]'::json) from pg_extension),
  'available', (select coalesce(json_agg(name), '[]'::json) from pg_available_extensions))::text`;

/** The two reads, checked strictly: names only, each a valid extension name. Throws extensions_check_failed otherwise. */
export function parseExtensionReads(sourceText, targetText) {
  const bad = () => { throw Object.assign(new Error('extensions_check_failed'), { code: 'extensions_check_failed' }); };
  let s, t;
  try { s = JSON.parse(String(sourceText).trim()); t = JSON.parse(String(targetText).trim()); } catch { bad(); }
  const names = list => Array.isArray(list) && list.every(n => typeof n === 'string' && EXT_NAME_RE.test(n));
  if (!Array.isArray(s) || !s.every(e => e && EXT_NAME_RE.test(e.name || '') && typeof e.used === 'boolean')) bad();
  if (!t || !names(t.installed) || !names(t.available)) bad();
  return { source: s.map(e => ({ name: e.name, used: e.used, schema: enableSchema(e.schema) })), target: { installed: t.installed, available: t.available } };
}

/**
 * Where an extension is turned on in the destination: the schema it has in the source when that is `extensions` or `public` (both exist
 * in every Supabase project), otherwise `extensions`. The copy itself creates other schemas; making one here first would clash with it.
 */
export const enableSchema = schema => (schema === 'public' ? 'public' : 'extensions');
/** The one write this module describes: turn the listed extensions on. Names were checked against EXT_NAME_RE, schemas are fixed words. */
export function enableExtensionsSql(list) {
  if (!Array.isArray(list) || !list.length || !list.every(e => EXT_NAME_RE.test(e?.name || '') && ['public', 'extensions'].includes(e?.schema))) {
    throw Object.assign(new Error('extensions_enable_failed'), { code: 'extensions_enable_failed' });
  }
  return list.map(e => `create extension if not exists "${e.name}" with schema ${e.schema};`).join('\n');
}

/**
 * Supabase Vector (owner rule 2026-11-24). Source vector DATA with no pgvector in the destination is a preflight failure;
 * pgvector in the source with no vector data, and none in the destination, is a yellow "needs attention" pass.
 *   sourceExt: pgvector installed in the source; sourceData: at least one non-empty vector value; targetExt: pgvector in the destination.
 */
export function vectorVerdict({ sourceExt, sourceData, targetExt, schema = null }, { autoEnable = false } = {}) {
  if (!sourceExt) return { status: 'pass', code: 'vector_unused' };
  if (targetExt) return { status: 'pass', code: sourceData ? 'vector_ready' : 'vector_ready_empty' };
  // Auto-enable on (owner 2026-11-24): pgvector is turned on in the destination as the first write, data or not.
  if (autoEnable) return { status: 'pass', code: 'vector_will_enable', enable: [{ name: 'vector', schema: enableSchema(schema) }] };
  return sourceData ? { status: 'fail', code: 'vector_missing_in_destination' } : { status: 'pass', code: 'vector_not_in_destination' };
}

const NOT_SYSTEM = `c.table_schema not in ('pg_catalog','information_schema','extensions','auth','storage','realtime','vault','graphql','graphql_public','net','cron','supabase_functions','supabase_migrations','pgsodium','pgbouncer') and c.table_schema !~ '^pg_'`;
/**
 * Source, read-only: is pgvector installed, and does any base table with a vector column (vector, halfvec, sparsevec) hold data?
 * Pure catalog + pg_relation_size check (never executes query_to_xml on views or customer tables, so it cannot exit 1 on RLS/view errors).
 */
export const VECTOR_SOURCE_SQL = `select json_build_object(
  'ext', exists (select 1 from pg_extension where extname = 'vector'),
  'schema', (select n.nspname from pg_extension e join pg_namespace n on n.oid = e.extnamespace where e.extname = 'vector'),
  'data', exists (
    select 1
    from pg_attribute a
    join pg_class cl on cl.oid = a.attrelid
    join pg_namespace ns on ns.oid = cl.relnamespace
    join pg_type ty on ty.oid = a.atttypid
    where cl.relkind in ('r', 'p')
      and a.attnum > 0 and not a.attisdropped
      and ty.typname in ('vector', 'halfvec', 'sparsevec')
      and ns.nspname not in ('pg_catalog','information_schema','extensions','auth','storage','realtime','vault','graphql','graphql_public','net','cron','supabase_functions','supabase_migrations','pgsodium','pgbouncer')
      and ns.nspname !~ '^pg_'
      and pg_relation_size(cl.oid) > 0
    limit 1
  ))::text`;
/** Destination, read-only: is pgvector turned on? */
export const VECTOR_TARGET_SQL = `select (exists (select 1 from pg_extension where extname = 'vector'))::text`;

/** True once no test is waiting or running. */
export const earlyTestsDone = tests => Array.isArray(tests) && tests.length > 0 && tests.every(t => !['pending', 'running'].includes(t.status));

/** Each side's reads as the page lists them: every read, with the refused ones marked. `results`: [{ side, step, status }]. */
export function itemsFor(side, results) {
  const reads = new Map(PREFLIGHT_READS.map(r => [r.step, r]));
  return (results || []).filter(r => r.side === side && reads.has(r.step))
    .map(r => {
      const good = r.status >= 200 && r.status < 300, refused = REFUSED.has(r.status);
      // Neither a clear yes nor a clear refusal (no answer, a rate limit, a server error): shown as not checked, never as passed.
      return { step: r.step, http: r.status, ok: good, ...(good || refused ? {} : { unverified: true }), ...(r.kind ? { kind: r.kind } : {}), ...(refused && r.message ? { message: r.message } : {}), ...(reads.get(r.step).need ? {} : { optional: true }) };
    });
}

/**
 * The tracker the copier keeps while it runs. `send(snapshot)` is called after every change (best effort, never throws).
 */
export function createEarlyTracker(send = () => {}) {
  const state = new Map(EARLY_TESTS.map(({ id }) => [id, { id, status: 'pending' }]));
  const snapshot = () => EARLY_TESTS.map(({ id }) => publicTest(state.get(id)));
  const emit = () => { try { send(snapshot()); } catch { /* reporting is best effort */ } };
  const set = (id, patch) => {
    if (!state.has(id)) return;
    state.set(id, { ...state.get(id), ...patch, id });
    emit();
  };
  return {
    snapshot,
    set,
    /** The beginning of the test phase: the package opened, the two sign-in tests start together. */
    begin() {
      state.set('package', { id: 'package', status: 'pass' });
      state.set('source_signin', { id: 'source_signin', status: 'running' });
      state.set('target_signin', { id: 'target_signin', status: 'running' });
      emit();
    },
    /**
     * The sign-in tests' result. `preflight`: the early test's answer ({ results, refused, via }) when it ran; `error`: what
     * stopped the sign-in, when something did. A side Supabase refused fails with its reads listed; a side the run never
     * reached is skipped.
     */
    signIn(preflight, error = null) {
      const via = preflight?.via || {};
      const fresh = {};
      for (const side of ['source', 'target']) {
        const id = `${side}_signin`;
        const items = preflight?.results ? itemsFor(side, preflight.results) : undefined;
        const refused = preflight ? (preflight.refused || []).filter(r => r.side === side) : [];
        const way = via[side] === 'token' ? 'token' : via[side] === 'signin' ? 'signin' : undefined;
        if (refused.length) fresh[id] = { status: 'fail', code: 'signin_preflight_refused', ...(way ? { via: way } : {}), http: refused[0].status, step: refused[0].step, ...(items ? { items } : {}) };
        else if (error && error.side === side) fresh[id] = { status: 'fail', code: WORD_RE.test(error.code || '') ? error.code : 'signin_failed', ...(way ? { via: way } : {}),
          ...(Number.isInteger(error.status) ? { http: error.status } : {}), ...(typeof error.step === 'string' ? { step: error.step } : {}), ...(items ? { items } : {}) };
        else fresh[id] = { status: 'pass', ...(way ? { via: way } : {}), ...(items ? { items } : {}) };
      }
      if (error && !error.preflight && error.side !== 'source' && error.side !== 'target') {
        // The sign-in itself failed before either side could be told apart (for example Supabase refused to finish it).
        fresh.source_signin = { status: 'fail', code: WORD_RE.test(error.code || '') ? error.code : 'signin_failed' };
        fresh.target_signin = { status: 'skipped' };
      } else if (error && error.side === 'source' && !preflight?.refused?.length) fresh.target_signin = { status: 'skipped' };
      for (const [id, patch] of Object.entries(fresh)) state.set(id, { id, ...patch });
      emit();
    },
    /** Something threw: the test that was running fails with the code, everything not reached is skipped. */
    stop(code) {
      for (const [id, t] of state) {
        if (t.status === 'running') state.set(id, { ...t, status: 'fail', ...(typeof code === 'string' && WORD_RE.test(code) && !t.code ? { code } : {}) });
        else if (t.status === 'pending') state.set(id, { id, status: 'skipped' });
      }
      emit();
    },
    /** The run got past every test: anything that did not apply is skipped. */
    finish() {
      for (const [id, t] of state) if (t.status === 'pending' || t.status === 'running') state.set(id, { id, status: t.status === 'running' ? 'pass' : 'skipped' });
      emit();
    },
  };
}
