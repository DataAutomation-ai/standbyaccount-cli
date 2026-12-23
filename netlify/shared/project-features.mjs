/**
 * Which "Settings" features a SOURCE project uses, for the lookup sign-in only (the "Find my project" flow).
 * A Supabase OAuth sign-in has no scope for /v1/projects/{ref}/config/storage and /config/realtime, so only a personal
 * access token can copy those two settings. This tells the setup screen whether that choice could matter.
 *
 * One fixed read-only statement on Supabase's read-only query route (the same route the sizes action uses). No user text
 * is ever put into the SQL; the project ref only goes in the URL, after a strict check. The answer is two booleans and two counts.
 */
import { REF_RE } from '../../cloud/helper/pb-inventory/handler.mjs';
import { runReadOnly } from './copy-inventory.mjs';

export const FEATURES_SQL = `SELECT
  (SELECT count(*) FROM storage.buckets)::bigint AS buckets,
  (SELECT count(*) FROM pg_publication_tables WHERE pubname = 'supabase_realtime')::bigint AS realtime_tables`;

/** A valid project ref from a request body, or null. */
export function featureRefFrom(raw) {
  return typeof raw === 'string' && REF_RE.test(raw) ? raw : null;
}

const count = v => { const n = Number(v); return Number.isSafeInteger(n) && n >= 0 ? n : null; };

function errorWord(status) {
  if (status === 401) return 'token_rejected';
  if (status === 403) return 'no_access';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  return 'supabase_error';
}

/** { ok: true, storage, realtime, buckets, realtimeTables } or { ok: false, error } (a fixed word, never Supabase's text). */
export async function detectProjectFeatures({ token, ref, run = runReadOnly }) {
  if (!featureRefFrom(ref)) return { ok: false, error: 'bad_ref' };
  try {
    const rows = await run({ token, projectRef: ref, query: FEATURES_SQL });
    const r = Array.isArray(rows) ? rows[0] : null;
    const buckets = count(r?.buckets), realtimeTables = count(r?.realtime_tables);
    if (buckets === null || realtimeTables === null) return { ok: false, error: 'features_unreadable' };
    return { ok: true, storage: buckets > 0, realtime: realtimeTables > 0, buckets, realtimeTables };
  } catch (error) {
    return { ok: false, error: error?.status ? errorWord(error.status) : 'supabase_unreachable' };
  }
}
