/**
 * Early test of the customer's Supabase sign-ins (owner, 2026-11-20: "fail as early as possible").
 *
 * Runs the moment the sealed package is opened, before any login role is made and before anything is written:
 * every Management API read the copy will need, on both projects, all at once. A copy whose sign-in cannot do the
 * job stops here with the full list of refused reads (fixed step words and HTTP statuses, never a value), instead of
 * failing one call at a time, or minutes later after the destination was touched.
 *
 * Read-only: GET calls only. Answers are thrown away (api-keys is asked for without reveal, so no key is fetched here).
 */
// No imports: the site's status endpoint reads publicRefused from here too (same as MANAGEMENT_API in cloud/runner/edge-functions.mjs).
const MANAGEMENT_API = 'https://api.supabase.com';
const REF_RE = /^[a-z0-9]{20}$/;

/**
 * The reads, in the order they are reported. `need`: a refusal stops the copy. The two settings Supabase gives a
 * sign-in no permission for at all (Storage and Realtime) are only reported: with a sign-in they are left for the
 * customer to set by hand, which the result card already says.
 */
export const PREFLIGHT_READS = Object.freeze([
  { step: 'project_details', path: '', need: true },
  { step: 'api_keys', path: '/api-keys?reveal=false', need: true },
  { step: 'database_settings', path: '/config/database/pooler', need: true },
  { step: 'functions_list', path: '/functions', need: true },
  { step: 'secrets_list', path: '/secrets', need: true },
  { step: 'auth_settings', path: '/config/auth', need: true },
  { step: 'data_api_settings', path: '/postgrest', need: true },
  { step: 'storage_settings', path: '/config/storage', need: false },
  { step: 'realtime_settings', path: '/config/realtime', need: false },
]);
export const PREFLIGHT_STEPS = Object.freeze(PREFLIGHT_READS.map(r => r.step));

/** A refusal: Supabase answered "not signed in", "not allowed" or "no such project for you". */
const REFUSED = new Set([401, 403, 404]);

/** The short message of a Supabase error reply ({ "message": "..." }), cleaned; undefined when there is none worth showing. */
export function refusalMessage(body) {
  const raw = typeof body?.message === 'string' ? body.message : typeof body?.error === 'string' ? body.error : '';
  const text = raw.replace(/[^A-Za-z0-9 .,:;'’()/_-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 160);
  return text.length >= 3 ? text : undefined;
}

async function probe(fetchImpl, token, ref, path) {
  let res;
  try {
    res = await fetchImpl(`${MANAGEMENT_API}/v1/projects/${ref}${path}`, { method: 'GET', headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  } catch { return { status: 0, kind: 'none' }; } // no answer at all: the connection never reached Supabase
  // What kind of answer it was, not its content: Supabase answers in JSON; a firewall or bot check in front of it answers with a web page.
  const type = String(res.headers?.get?.('content-type') || '').toLowerCase();
  const kind = type.includes('json') ? 'json' : type.includes('html') ? 'html' : 'other';
  // A refusal's own words (Supabase's short error message, for example "Forbidden resource"), so the customer can read the exact error:
  // only for a refusal, only from a JSON reply, cut to a fixed alphabet and 160 characters. Never a body, never anything else.
  let message;
  if (REFUSED.has(res.status) && kind === 'json' && typeof res.text === 'function') {
    try { message = refusalMessage(JSON.parse((await res.text()).slice(0, 2000))); } catch { /* no message */ }
  } else { try { await res.body?.cancel?.(); } catch { /* the answer is not needed */ } }
  return { status: res.status, kind, ...(message ? { message } : {}) };
}

/**
 * sides: { source: { token, ref, via }, target: { token, ref, via } }, via = 'signin' | 'token'.
 * Returns { refused: [{ side, step, status, via }], notChecked: [{ side, step, status, via }], results: [{ side, step, status }], checks, ms }.
 * Only 401/403/404 count as refused; anything else (a 5xx, a network error, a 429) is left to the real call, which retries.
 */
export async function preflightSignIns(sides, { fetchImpl = globalThis.fetch, clock = Date.now } = {}) {
  const started = clock();
  const jobs = [];
  for (const side of ['source', 'target']) {
    const s = sides?.[side];
    if (!s || typeof s.token !== 'string' || !s.token || !REF_RE.test(s.ref || '')) continue;
    for (const read of PREFLIGHT_READS) jobs.push({ side, via: s.via === 'signin' ? 'signin' : 'token', read, run: probe(fetchImpl, s.token, s.ref, read.path) });
  }
  const answers = await Promise.all(jobs.map(j => j.run));
  const refused = [], notChecked = [], results = [];
  jobs.forEach((j, i) => {
    const { status, kind, message } = answers[i];
    // Every read's answer (a step word, a status and the kind of answer, never a value), so the customer sees each test pass or fail.
    results.push({ side: j.side, step: j.read.step, status, kind, ...(message ? { message } : {}) });
    if (!REFUSED.has(status)) return;
    const row = { side: j.side, step: j.read.step, status, via: j.via };
    (j.read.need ? refused : notChecked).push(row);
  });
  return { refused, notChecked, results, checks: jobs.length, ms: Math.max(0, clock() - started) };
}

/** One run-log line per refused read, in plain words; never a value. */
export function preflightLines(result) {
  const who = r => `${r.side === 'source' ? 'source' : 'destination'} ${r.via === 'signin' ? 'Supabase sign-in' : 'access token'}`;
  const lines = [];
  for (const r of result.refused) lines.push(`early test: ${who(r)} refused at ${r.step} (HTTP ${r.status})`);
  for (const r of result.notChecked) lines.push(`early test: ${who(r)} cannot read ${r.step} (HTTP ${r.status}); those settings are left for you to set by hand`);
  return lines;
}

/** The refused list as it goes in the finish report: fixed words and numbers only, at most 18 rows. */
export function publicRefused(rows) {
  if (!Array.isArray(rows)) return [];
  return rows.slice(0, 18).filter(r => r && ['source', 'target'].includes(r.side) && PREFLIGHT_STEPS.includes(r.step)
    && Number.isInteger(r.status) && r.status >= 100 && r.status <= 599 && ['signin', 'token'].includes(r.via))
    .map(r => ({ side: r.side, step: r.step, status: r.status, via: r.via }));
}
