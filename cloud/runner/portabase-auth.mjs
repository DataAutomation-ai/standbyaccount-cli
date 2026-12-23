/**
 * Portabase session verification for the Cloud Run runner.
 *
 * The runner image ships only cloud/runner + utility (not netlify/), so this mirrors
 * netlify/shared/supabase-auth.mjs#verifySupabaseUser with a plain fetch to Supabase Auth
 * GET /auth/v1/user. The URL and publishable key are public values; override them with
 * PORTABASE_AUTH_SUPABASE_URL / PORTABASE_AUTH_SUPABASE_ANON_KEY.
 */

const DEFAULT_AUTH_URL = 'https://eoiqvdmvgaurlecdzqkp.supabase.co';
const DEFAULT_PUBLISHABLE_KEY = 'sb_publishable_OSrYsvzHMubG3YWYUSq6vw_BqEpNQyL';

export function bearerFromAuthorization(header) {
  const match = String(header || '').match(/^Bearer\s+(\S+)\s*$/i);
  return match ? match[1] : '';
}

/**
 * @returns {Promise<{ id: string, email: string }>} the verified Portabase user
 * @throws Error('unauthorized') for a missing, malformed or rejected JWT
 */
export async function verifyPortabaseJwt(authorizationHeader, { env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const jwt = bearerFromAuthorization(authorizationHeader);
  // Supabase Auth JWTs are three base64url segments; refuse anything else before any network call.
  if (!jwt || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jwt)) throw new Error('unauthorized');
  const url = String(env.PORTABASE_AUTH_SUPABASE_URL || DEFAULT_AUTH_URL).replace(/\/$/, '');
  const apikey = String(env.PORTABASE_AUTH_SUPABASE_ANON_KEY || DEFAULT_PUBLISHABLE_KEY);
  let res;
  try {
    res = await fetchImpl(`${url}/auth/v1/user`, {
      method: 'GET',
      headers: { apikey, Authorization: `Bearer ${jwt}` },
      redirect: 'error',
    });
  } catch {
    throw new Error('unauthorized');
  }
  if (!res || !res.ok) throw new Error('unauthorized');
  let user;
  try { user = await res.json(); } catch { throw new Error('unauthorized'); }
  if (!user || typeof user.id !== 'string' || !user.id) throw new Error('unauthorized');
  return { id: user.id, email: String(user.email || '').toLowerCase() };
}
