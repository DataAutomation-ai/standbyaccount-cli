/**
 * Supabase project API keys: one place that knows both formats.
 *
 *  - New keys (2025+): `sb_secret_…` (elevated, server only) and `sb_publishable_…`
 *    (anon-equivalent). They are NOT JWTs: send them on the `apikey` header only,
 *    never as `Authorization: Bearer`. Secret keys are refused (401) when the
 *    User-Agent looks like a browser, so server code must not send a browser UA.
 *  - Legacy keys: JWTs (`eyJ…`) with role `service_role` or `anon`. They keep the
 *    old behaviour: `apikey` + `Authorization: Bearer <jwt>`. Supabase can disable
 *    them per project ("Legacy API keys are disabled", HTTP 401).
 *
 * Dependency-free and isomorphic (Node runner, Netlify functions, browser UI).
 * Nothing here logs, returns or embeds a key value in an error message.
 */

export const SECRET_KEY_PREFIX = 'sb_secret_';
export const PUBLISHABLE_KEY_PREFIX = 'sb_publishable_';
/** Explicit non-browser User-Agent for server-side calls made with a secret key. */
export const SERVER_USER_AGENT = 'portabase-server/1';

export const LEGACY_KEYS_DISABLED_MESSAGE = 'Your Supabase project has legacy API keys disabled. '
  + 'Paste a secret key (sb_secret_...) from Settings > API Keys.';
export const STORAGE_AUTH_MESSAGE = 'Supabase Storage rejected the API key (HTTP 401/403). '
  + 'Paste a secret key (sb_secret_...) or the legacy service_role key from Settings > API Keys.';
export const PUBLISHABLE_AS_SECRET_MESSAGE = 'That is a publishable key (sb_publishable_...), which cannot read Storage or Auth. '
  + 'Paste a secret key (sb_secret_...) from Settings > API Keys.';
export const ANON_AS_SECRET_MESSAGE = 'That is the legacy anon key, which cannot read Storage or Auth. '
  + 'Paste a secret key (sb_secret_...) or the legacy service_role key from Settings > API Keys.';
export const SECRET_AS_PUBLISHABLE_MESSAGE = 'That is a secret key (sb_secret_...). Never use it in a browser or as a public key. '
  + 'Paste the publishable key (sb_publishable_...) or the legacy anon key instead.';
export const SERVICE_ROLE_AS_PUBLISHABLE_MESSAGE = 'That is the legacy service_role key. Never use it as a public key. '
  + 'Paste the publishable key (sb_publishable_...) or the legacy anon key instead.';
export const UNRECOGNIZED_KEY_MESSAGE = 'That does not look like a Supabase API key. '
  + 'Copy a secret key (sb_secret_...) from Settings > API Keys, or the legacy service_role JWT.';
export const JWT_ROLE_AS_SECRET_MESSAGE = 'That JWT is not the service_role key (it is limited by row-level security). '
  + 'Paste a secret key (sb_secret_...) or the legacy service_role key from Settings > API Keys.';
export const MALFORMED_KEY_MESSAGE = 'That Supabase API key looks truncated or incomplete. '
  + 'Copy the whole key again from Settings > API Keys.';
export const UNRECOGNIZED_PUBLIC_KEY_MESSAGE = 'That does not look like a Supabase API key. '
  + 'Copy the publishable key (sb_publishable_...) from Settings > API Keys, or the legacy anon JWT.';

const NEW_KEY_BODY = /^[A-Za-z0-9_-]{8,}$/;
const JWT_SHAPE = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function decodeBase64Url(part) {
  const b64 = part.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  if (typeof atob === 'function') return atob(padded);
  return Buffer.from(padded, 'base64').toString('utf8');
}

/** Role claim of a legacy Supabase JWT, or null. Does not verify the signature. */
export function legacyJwtRole(key) {
  if (typeof key !== 'string' || !JWT_SHAPE.test(key.trim())) return null;
  try {
    const payload = JSON.parse(decodeBase64Url(key.trim().split('.')[1]));
    return typeof payload?.role === 'string' ? payload.role : null;
  } catch {
    return null;
  }
}

/**
 * Classify a key without revealing it:
 *  'missing' | 'secret' | 'publishable' | 'legacy_service_role' | 'legacy_anon' | 'legacy_jwt' | 'unknown'
 */
export function supabaseKeyKind(key) {
  if (typeof key !== 'string' || !key.trim()) return 'missing';
  const value = key.trim();
  if (value.startsWith(SECRET_KEY_PREFIX)) return NEW_KEY_BODY.test(value.slice(SECRET_KEY_PREFIX.length)) ? 'secret' : 'unknown';
  if (value.startsWith(PUBLISHABLE_KEY_PREFIX)) return NEW_KEY_BODY.test(value.slice(PUBLISHABLE_KEY_PREFIX.length)) ? 'publishable' : 'unknown';
  if (JWT_SHAPE.test(value)) {
    const role = legacyJwtRole(value);
    return role === 'service_role' ? 'legacy_service_role' : role === 'anon' ? 'legacy_anon' : 'legacy_jwt';
  }
  return 'unknown';
}

/** New-format (non-JWT) key: `sb_secret_…` or `sb_publishable_…`. */
export function isModernApiKey(key = '') {
  return typeof key === 'string' && (key.startsWith(SECRET_KEY_PREFIX) || key.startsWith(PUBLISHABLE_KEY_PREFIX));
}

export const isSecretKey = key => supabaseKeyKind(key) === 'secret';
export const isPublishableKey = key => supabaseKeyKind(key) === 'publishable';
/** Elevated (server) key in either format. */
export const isElevatedKey = key => ['secret', 'legacy_service_role'].includes(supabaseKeyKind(key));

const BROWSER_UA = /mozilla\/|applewebkit|chrome\/|safari\/|firefox\/|edg\//i;
export const looksLikeBrowserUserAgent = value => typeof value === 'string' && BROWSER_UA.test(value);
const isBrowserRuntime = () => typeof window !== 'undefined' && typeof document !== 'undefined';

/**
 * Request headers for a Supabase project API key, chosen by key format.
 *  - sb_secret_ / sb_publishable_: `apikey` only (never Bearer).
 *  - legacy JWT (or unknown, e.g. self-hosted): `apikey` + `Authorization: Bearer`.
 * `extra` headers are merged after, except that an Authorization header is never
 * added for new keys and a browser-like User-Agent is never sent with a secret key.
 */
export function supabaseAuthHeaders(key, extra = {}) {
  if (typeof key !== 'string' || !key.trim()) throw Object.assign(new Error('A Supabase API key is required.'), { code: 'supabase_key_required' });
  const value = key.trim();
  const modern = isModernApiKey(value);
  const headers = { apikey: value, ...(modern ? {} : { Authorization: `Bearer ${value}` }) };
  for (const [name, headerValue] of Object.entries(extra || {})) {
    const lower = name.toLowerCase();
    if (lower === 'apikey') continue;
    if (modern && lower === 'authorization' && /^bearer\s+sb_/i.test(String(headerValue))) continue;
    if (lower === 'user-agent' && value.startsWith(SECRET_KEY_PREFIX) && looksLikeBrowserUserAgent(headerValue)) continue;
    headers[name] = headerValue;
  }
  if (value.startsWith(SECRET_KEY_PREFIX) && !isBrowserRuntime()
    && !Object.keys(headers).some(name => name.toLowerCase() === 'user-agent')) {
    headers['User-Agent'] = SERVER_USER_AGENT;
  }
  return headers;
}

/** Back-compat name used by the engine. */
export const supabaseHeaders = supabaseAuthHeaders;

/**
 * Validate a key pasted for an elevated slot (service_role / secret).
 * Returns { ok: true, kind } or { ok: false, kind, code, message }.
 * `strict`: also refuse unrecognized formats (UI); servers stay lenient for
 * self-hosted / local keys and only refuse a definitely-wrong key type.
 */
export function validateElevatedKey(key, { strict = false } = {}) {
  const kind = supabaseKeyKind(key);
  if (kind === 'secret' || kind === 'legacy_service_role') return { ok: true, kind };
  if (kind === 'missing') return { ok: false, kind, code: 'supabase_key_required', message: 'A Supabase secret key (sb_secret_...) is required.' };
  if (kind === 'publishable') return { ok: false, kind, code: 'publishable_key_not_allowed', message: PUBLISHABLE_AS_SECRET_MESSAGE };
  if (kind === 'legacy_anon') return { ok: false, kind, code: 'anon_key_not_allowed', message: ANON_AS_SECRET_MESSAGE };
  // A JWT whose role is not service_role (e.g. a user's `authenticated` session token) can
  // read only what RLS lets it see: Storage would list a filtered set and a copy could
  // "verify" while silently skipping objects. Refused even in lenient mode.
  if (kind === 'legacy_jwt') return { ok: false, kind, code: 'jwt_role_not_allowed', message: JWT_ROLE_AS_SECRET_MESSAGE };
  if (kind === 'unknown' && isModernApiKey(String(key).trim())) return { ok: false, kind, code: 'malformed_key', message: MALFORMED_KEY_MESSAGE };
  if (!strict) return { ok: true, kind };
  return { ok: false, kind, code: 'unrecognized_key', message: UNRECOGNIZED_KEY_MESSAGE };
}

/** Validate a key pasted for a public slot (anon / publishable). */
export function validatePublishableKey(key, { strict = false } = {}) {
  const kind = supabaseKeyKind(key);
  if (kind === 'publishable' || kind === 'legacy_anon') return { ok: true, kind };
  if (kind === 'missing') return { ok: false, kind, code: 'supabase_key_required', message: 'A Supabase publishable key (sb_publishable_...) is required.' };
  if (kind === 'secret') return { ok: false, kind, code: 'secret_key_not_allowed', message: SECRET_AS_PUBLISHABLE_MESSAGE };
  if (kind === 'legacy_service_role') return { ok: false, kind, code: 'service_role_key_not_allowed', message: SERVICE_ROLE_AS_PUBLISHABLE_MESSAGE };
  if (!strict) return { ok: true, kind };
  return { ok: false, kind, code: 'unrecognized_key', message: UNRECOGNIZED_PUBLIC_KEY_MESSAGE };
}

const LEGACY_DISABLED_RE = /legacy\s+api\s+keys?\s+(?:are|is)\s+disabled/i;

/** True when a response body says the project's legacy JWT keys are disabled. */
export const isLegacyKeysDisabledText = text => typeof text === 'string' && LEGACY_DISABLED_RE.test(text);

/**
 * Map an HTTP failure from a Supabase project API to a stable reason, or null
 * when it is not an auth failure. Only status + a regex test on the body are
 * used; the body itself is never returned.
 *   'legacy_keys_disabled' | 'auth'
 */
export function supabaseAuthFailure(status, bodyText = '') {
  if (isLegacyKeysDisabledText(bodyText)) return 'legacy_keys_disabled';
  if (status === 401 || status === 403) return 'auth';
  return null;
}

/** Read at most `limit` chars of a response body for classification only (never log it). */
export async function peekBody(response, limit = 2048) {
  try {
    const text = await response.text();
    return text.slice(0, limit);
  } catch {
    return '';
  }
}

/**
 * Wrap a fetch so a new-format key never leaves as `Authorization: Bearer sb_…`.
 * Needed for @supabase/supabase-js (2.112), whose PostgREST/Storage fetch and Auth
 * client add `Bearer <supabaseKey>` for every key format (only Functions omit it).
 * A real session JWT on Authorization is left alone; legacy JWT keys are untouched.
 */
export function apikeyOnlyFetch(fetchImpl = globalThis.fetch) {
  return (input, init = {}) => {
    const headers = new Headers(init?.headers || (typeof input === 'object' && input?.headers) || undefined);
    const auth = headers.get('authorization');
    if (auth && /^bearer\s+sb_(?:secret|publishable)_/i.test(auth)) headers.delete('authorization');
    return fetchImpl(input, { ...init, headers });
  };
}

/**
 * Elevated key from a Management API `/api-keys?reveal=true` list: the new secret key
 * first (it still works when legacy keys are disabled), then the legacy service_role JWT.
 * Returns '' when neither is present.
 */
export function selectAdminApiKey(keys) {
  if (!Array.isArray(keys)) return '';
  const values = keys.map(item => (typeof item?.api_key === 'string' ? item.api_key : ''));
  return values.find(value => supabaseKeyKind(value) === 'secret')
    || values.find(value => supabaseKeyKind(value) === 'legacy_service_role')
    || values[keys.findIndex(item => item?.type === 'secret' || item?.name === 'secret')]
    || values[keys.findIndex(item => item?.name === 'service_role')]
    || '';
}

/** True for a code that means the project refused the API key (wrong key / legacy disabled). */
export const isKeyAuthCode = code => typeof code === 'string'
  && (/legacy_keys_disabled$/.test(code) || /^(?:storage|supabase|target|source)_auth$/.test(code));

/** Customer-facing message for an auth failure code (fixed text, no key, no body). */
export function supabaseAuthErrorMessage(code) {
  if (/legacy_keys_disabled/.test(String(code || ''))) return LEGACY_KEYS_DISABLED_MESSAGE;
  if (/(^|_)auth($|_)|unauthorized/.test(String(code || ''))) return STORAGE_AUTH_MESSAGE;
  return null;
}
