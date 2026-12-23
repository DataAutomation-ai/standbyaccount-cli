// pb-inventory-helper: a small Edge Function installed on the CUSTOMER'S OWN Supabase project.
//
// Why it exists: api.supabase.com refuses browser calls from any site except supabase.com, and Portabase promises a
// customer's PAT never reaches a Portabase server. So the browser sends the PAT here, to the customer's own project;
// this function calls api.supabase.com with it and returns the answer. See docs/COCKPIT-SPEC.md section 2a.
//
// What it can do (and nothing else):
//   orgs     -> the organizations the PAT can see
//   projects -> the projects the PAT can see
//   size     -> one project's size, from ONE fixed query on Supabase's read-only query route
// The PAT is used for the one request it came with. It is never stored and never logged.

export const SUPABASE_API = 'https://api.supabase.com/v1';
export const PAT_HEADER = 'x-pb-pat';
export const PAT_RE = /^sbp_[A-Za-z0-9_]{20,120}$/;
export const REF_RE = /^[a-z]{20}$/;

// Portabase's own site, plus a developer's own machine (the PAT, not the origin, is what grants access).
const ALLOWED_ORIGINS = new Set(['https://portabase.dev', 'https://www.portabase.dev', 'https://standbyaccount.com', 'https://www.standbyaccount.com']);
const LOCAL_ORIGIN_RE = /^http:\/\/(localhost|127\.0\.0\.1):\d{2,5}$/;
export const originAllowed = origin => typeof origin === 'string' && (ALLOWED_ORIGINS.has(origin) || LOCAL_ORIGIN_RE.test(origin));

// One fixed, read-only size query: database bytes, log-table bytes (left out of a default backup) and Storage file bytes.
export const SIZE_SQL = `SELECT
  pg_database_size(current_database())::bigint AS db_bytes,
  (SELECT coalesce(sum(pg_total_relation_size(c.oid)), 0) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','m') AND (
         (n.nspname = 'cron' AND c.relname = 'job_run_details')
      OR (n.nspname = 'net' AND c.relname IN ('_http_response','http_request_queue'))
      OR (n.nspname = 'realtime' AND (c.relname = 'messages' OR c.relname ~ '^messages_'))
      OR (n.nspname IN ('_analytics','_realtime','_supavisor'))
      OR (n.nspname = 'auth' AND c.relname = 'audit_log_entries')))::bigint AS log_bytes,
  (SELECT coalesce(sum((metadata->>'size')::bigint), 0) FROM storage.objects)::bigint AS storage_bytes,
  (SELECT count(*) FROM storage.objects)::bigint AS storage_files`;

const num = v => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : null; };
const short = (v, max = 200) => (typeof v === 'string' ? v.slice(0, max) : null);

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': `content-type, ${PAT_HEADER}`,
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
}

function reply(status, body, origin) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...(origin ? corsHeaders(origin) : {}) },
  });
}

/** Supabase's status, reduced to a fixed word. The upstream body is never passed back. */
function upstreamError(status) {
  if (status === 401) return 'pat_rejected';
  if (status === 403) return 'no_access';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  return 'supabase_error';
}

export function createHandler({ fetchImpl = fetch, timeoutMs = 20000 } = {}) {
  const call = (path, pat, init = {}) => fetchImpl(`${SUPABASE_API}${path}`, {
    ...init,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
    headers: { Authorization: `Bearer ${pat}`, 'Content-Type': 'application/json' },
  });

  return async function handler(req) {
    const origin = req.headers.get('origin');
    if (!originAllowed(origin)) return reply(403, { ok: false, error: 'origin_not_allowed' });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
    if (req.method !== 'POST') return reply(405, { ok: false, error: 'method_not_allowed' }, origin);

    const pat = (req.headers.get(PAT_HEADER) || '').trim();
    if (!PAT_RE.test(pat)) return reply(400, { ok: false, error: 'pat_missing_or_malformed' }, origin);

    let body;
    try { body = await req.json(); } catch { return reply(400, { ok: false, error: 'bad_json' }, origin); }
    const action = body?.action;

    try {
      if (action === 'orgs') {
        const res = await call('/organizations', pat);
        if (!res.ok) return reply(502, { ok: false, error: upstreamError(res.status), status: res.status }, origin);
        const rows = await res.json();
        const orgs = (Array.isArray(rows) ? rows : []).map(o => ({ id: short(o.id || o.slug, 80), name: short(o.name, 120) })).filter(o => o.id);
        return reply(200, { ok: true, orgs }, origin);
      }

      if (action === 'projects') {
        const res = await call('/projects', pat);
        if (!res.ok) return reply(502, { ok: false, error: upstreamError(res.status), status: res.status }, origin);
        const rows = await res.json();
        const projects = (Array.isArray(rows) ? rows : [])
          .filter(p => REF_RE.test(p?.id || p?.ref || ''))
          .map(p => ({
            ref: p.ref || p.id,
            name: short(p.name, 120),
            orgId: short(p.organization_id || p.organization_slug, 80),
            region: short(p.region, 40),
            status: short(p.status, 40),
          }));
        return reply(200, { ok: true, projects }, origin);
      }

      if (action === 'size') {
        const ref = String(body?.ref || '');
        if (!REF_RE.test(ref)) return reply(400, { ok: false, error: 'bad_ref' }, origin);
        const res = await call(`/projects/${ref}/database/query/read-only`, pat, { method: 'POST', body: JSON.stringify({ query: SIZE_SQL }) });
        if (!res.ok) return reply(502, { ok: false, error: upstreamError(res.status), status: res.status, ref }, origin);
        const rows = await res.json();
        const r = Array.isArray(rows) ? rows[0] : null;
        const size = { dbBytes: num(r?.db_bytes), logBytes: num(r?.log_bytes), storageBytes: num(r?.storage_bytes), storageFiles: num(r?.storage_files) };
        if (Object.values(size).some(v => v === null)) return reply(502, { ok: false, error: 'size_unreadable', ref }, origin);
        return reply(200, { ok: true, ref, size }, origin);
      }

      return reply(400, { ok: false, error: 'unknown_action' }, origin);
    } catch (error) {
      const timedOut = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      return reply(504, { ok: false, error: timedOut ? 'supabase_timeout' : 'supabase_unreachable' }, origin);
    }
  };
}
