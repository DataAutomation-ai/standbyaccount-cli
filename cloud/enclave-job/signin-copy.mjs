/**
 * Sign-in copy (docs/SIGNIN-INTO-RUNNER-PLAN.md): the customer signs in to Supabase live, and the sign-in lands here,
 * in the attested copier, not on PortaBase's servers.
 *
 * The browser seals { code, codeVerifier } per side to this copier. Our servers only ever saw the one-time code
 * (on the OAuth callback), which is useless without the PKCE verifier. The copier finishes the sign-in with our OAuth
 * client secret (from its job secret, released only to this attested image), then, ONLY for the two projects the
 * control plane locked, asks Supabase for the project's secret key and a temporary database login, exactly as the
 * Supabase CLI does. It renews those logins during the copy and drops them at the end; the tokens die with the VM.
 *
 * Everything here runs inside the copier. Error codes never contain values.
 */
import { exchangeSupabaseOAuthCode, refreshSupabaseAccessToken } from '../runner/supabase-oauth.mjs';
import { createLoginRole, deleteLoginRoles, resolveCopyEndpoint } from '../../netlify/shared/copy-resolve.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Refresh the access token this long before it expires. */
const ACCESS_REFRESH_MARGIN_MS = 5 * 60_000;

/**
 * One live sign-in held in memory: the access token, renewed with the refresh token when it is about to expire.
 * Never logged, never returned anywhere outside this module's callers.
 */
export function createSignIn(tokens, client, { fetchImpl = globalThis.fetch, clock = Date.now, refresh = refreshSupabaseAccessToken } = {}) {
  const state = { accessToken: tokens.accessToken, refreshToken: tokens.refreshToken || null, expiresAt: tokens.expiresAt || null, pat: tokens.pat || null };
  let inflightRefresh = null;
  return {
    async token() {
      if (state.refreshToken && state.expiresAt && state.expiresAt - clock() < ACCESS_REFRESH_MARGIN_MS) await this.refresh();
      return state.accessToken;
    },
    async refresh() {
      if (state.pat) fail('pat_rejected'); // a PAT cannot be renewed: it was refused, deleted or expired
      if (!state.refreshToken) fail('signin_expired');
      // Deduplicate concurrent refreshes so single-use Supabase refresh tokens are never rotated twice at once.
      if (inflightRefresh) return inflightRefresh;
      inflightRefresh = (async () => {
        const next = await refresh({ refreshToken: state.refreshToken, clientId: client.clientId, clientSecret: client.clientSecret, fetchImpl });
        if (typeof next?.accessToken !== 'string' || !next.accessToken) fail('signin_expired');
        Object.assign(state, { accessToken: next.accessToken, refreshToken: next.refreshToken || state.refreshToken, expiresAt: next.expiresAt || null });
        return state.accessToken;
      })().finally(() => { inflightRefresh = null; });
      return inflightRefresh;
    },
    /** The refresh token held now (Supabase rotates it on refresh): kept only in a sealed schedule bundle. */
    currentRefreshToken() { return state.refreshToken; },
    /** What a sealed schedule bundle keeps for this side: the PAT, or the current refresh token. */
    bundleSide() { return state.pat ? { pat: state.pat } : state.refreshToken ? { refreshToken: state.refreshToken } : null; },
    forget() { state.accessToken = null; state.refreshToken = null; state.expiresAt = null; state.pat = null; },
  };
}

/**
 * Did Supabase really refuse this stored sign-in? Only an HTTP 400/401/403 answer to the renewal counts (invalid_grant, invalid_client, ...).
 * A network failure, timeout, 408/429/5xx, an unusable body or an error with no status is a passing failure. Only the status and fixed
 * code words are read, never Supabase's message text.
 */
function refusedBySupabase(error) {
  if (error?.code === 'invalid_token_response' || error?.code === 'oauth_network_error') return false;
  return [400, 401, 403].includes(error?.status);
}

/**
 * Finish one Supabase sign-in here, with the verifier only this copier received. A scheduled run instead brings the
 * refresh token from its sealed bundle ({ refreshToken }) and turns it into a fresh access token.
 */
export async function finishSignIn(side, client, { fetchImpl = globalThis.fetch, exchange = exchangeSupabaseOAuthCode, clock = Date.now, refresh = undefined } = {}) {
  // Immediate Enclave OAuth Exchange: already exchanged into a live SignIn in enclave memory during the handoff wait.
  if (side?.liveSignIn && typeof side.liveSignIn.token === 'function') return side.liveSignIn;
  // A Personal Access Token: nothing to finish, no OAuth client needed.
  if (side.pat !== undefined) return createSignIn({ accessToken: side.pat, pat: side.pat }, client || {}, { fetchImpl, clock });
  if (!client) fail('signin_unavailable');
  if (side.refreshToken !== undefined) {
    const signIn = createSignIn({ accessToken: null, refreshToken: side.refreshToken, expiresAt: null }, client, { fetchImpl, clock, ...(refresh ? { refresh } : {}) });
    try { await signIn.refresh(); } catch (error) { fail(refusedBySupabase(error) ? 'schedule_signin_expired' : 'schedule_signin_unreachable'); }
    return signIn;
  }
  let tokens;
  try {
    tokens = await exchange({ code: side.code, codeVerifier: side.codeVerifier, redirectUri: client.redirectUri,
      clientId: client.clientId, clientSecret: client.clientSecret, fetchImpl });
  } catch { fail('signin_exchange_failed'); }
  if (typeof tokens?.accessToken !== 'string' || !tokens.accessToken) fail('signin_exchange_failed');
  return createSignIn(tokens, client, { fetchImpl, clock });
}

/** Tries of the database session check when no host answers: one dropped connection must not end a copy. */
const SESSION_ATTEMPTS = 3;

/** Management API failures, as codes the customer can act on. */
function sideError(error, side) {
  const code = typeof error?.code === 'string' ? error.code : '';
  if (/^management_http_(401|403|404)$/.test(code) || (code === 'api_keys_discovery_failed' && [401, 403, 404].includes(error?.status))) return `${side}_signin_no_access`;
  if (code === 'service_role_key_not_found') return `${side}_no_secret_key`;
  if (code === 'project_not_active') return `${side}_not_active`;
  if (/^(source|target)_(not_postgres|unreachable)$/.test(code)) return code;
  return `${side}_resolve_failed`;
}

/** The bundle side of a sign-in that came from a stored refresh token (so it was renewed and rotated); null for a PAT or a live sign-in. */
function renewedSide(side, signIn) {
  return side?.refreshToken !== undefined ? signIn.bundleSide() : null;
}

/** Hand renewed sides to the caller on a non-enumerable property (never serialised, spread or logged). */
function attachRenewed(error, renewed) {
  const value = {};
  for (const side of ['source', 'target']) if (renewed[side]) value[side] = renewed[side];
  if (!error || typeof error !== 'object' || !Object.keys(value).length) return;
  try { Object.defineProperty(error, 'renewedSides', { value, enumerable: false, configurable: true }); } catch { /* nothing to attach to */ }
}

/**
 * A stand-in session for saving a bundle after a failure: the previous bundle's sides with the renewed ones laid over them.
 * Returns null when the failure carries nothing renewed.
 */
export function rescueSession(previous, error) {
  const renewed = error?.renewedSides;
  if (!renewed || !previous?.source) return null;
  // Capsule only has no destination sign-in (target: null).
  const target = !previous.target ? null : previous.target.sameAs === 'source' ? previous.target : (renewed.target || previous.target);
  return { refreshTokens: () => ({ source: renewed.source || previous.source, target }) };
}

/**
 * Turn the two sign-ins into engine endpoints for exactly the two locked refs. Returns the endpoints plus a
 * `session` handle used to renew logins during the copy and to drop them (and forget the tokens) at the end.
 */
export async function resolveSignInEndpoints({ sides, refs, client, targetClient = client, fetchImpl = globalThis.fetch, clock = Date.now,
  exchange, refresh = undefined, resolve = resolveCopyEndpoint, checkSession = null, prepareSession = null, ca = undefined, preflight = null }) {
  // Capsule only: no destination project, so no destination sign-in. Both the side and its ref must be absent.
  const sourceOnly = !sides.target && !refs.target;
  const sameAccount = !sourceOnly && sides.target.sameAs === 'source';
  const names = sourceOnly ? ['source'] : ['source', 'target'];
  // The source signs in with the source's (read-only) app and the destination with the destination's (write) app. A sign-in
  // made with the source's app cannot be reused for the destination, so "same account" needs its own destination sign-in.
  if (sameAccount && targetClient && client && targetClient.clientId !== client.clientId) fail('same_account_needs_own_signin');
  const sourceSignIn = await finishSignIn(sides.source, client, { fetchImpl, exchange, clock, refresh });
  let targetSignIn = sourceSignIn;
  if (!sameAccount && !sourceOnly) {
    try { targetSignIn = await finishSignIn(sides.target, targetClient, { fetchImpl, exchange, clock, refresh }); } catch (error) {
      // The source sign-in was renewed (its refresh token rotated) before the destination failed: hand the new token to the caller.
      attachRenewed(error, { source: renewedSide(sides.source, sourceSignIn) });
      sourceSignIn.forget();
      throw error;
    }
  }
  const signIns = sourceOnly ? { source: sourceSignIn } : { source: sourceSignIn, target: targetSignIn };
  const created = [];
  const session = {
    signIns,
    created,
    /** The sign-ins as a schedule bundle keeps them, or null when a side has no refresh token. */
    refreshTokens() {
      const source = sourceSignIn.bundleSide(), target = sameAccount || sourceOnly ? null : targetSignIn.bundleSide();
      if (!source || (!sameAccount && !sourceOnly && !target)) return null;
      return { source, target: sameAccount ? { sameAs: 'source' } : target };
    },
    /** Fresh passwords for both login roles: { source, target } or null when renewal failed (the copy reports the real failure). */
    async renew({ create = createLoginRole } = {}) {
      const out = {};
      for (const side of names) {
        const run = async () => create({ token: await signIns[side].token(), projectRef: refs[side], readOnly: false, fetchImpl });
        let login;
        try { login = await run(); } catch (error) {
          if (error?.code !== 'management_http_401') return null;
          try { await signIns[side].refresh(); login = await run(); } catch { return null; }
        }
        if (typeof login?.password !== 'string' || !login.password) return null;
        out[side] = login.password;
      }
      return out;
    },
    /** Drop the login roles this copier made and forget both sign-ins. Never throws. */
    async close({ drop = deleteLoginRoles } = {}) {
      for (const side of new Set(created)) {
        try { await drop({ token: await signIns[side].token(), projectRef: refs[side], fetchImpl }); } catch { /* the role's own TTL is the backstop */ }
      }
      sourceSignIn.forget(); targetSignIn.forget();
    },
  };
  const endpoints = {};
  try {
    // Early test: every read the copy needs, both projects at once, before any login role is made.
    if (preflight) {
      const via = s => (s.bundleSide()?.pat ? 'token' : 'signin');
      const result = await preflight({ source: { token: await sourceSignIn.token(), ref: refs.source, via: via(sourceSignIn) },
        ...(sourceOnly ? {} : { target: { token: await targetSignIn.token(), ref: refs.target, via: via(targetSignIn) } }) }, { fetchImpl });
      session.preflight = { ...result, via: { source: via(sourceSignIn), target: sameAccount ? via(sourceSignIn) : via(targetSignIn) } };
      if (result.refused.length) {
        const first = result.refused[0];
        throw Object.assign(new Error('signin_preflight_refused'), { code: 'signin_preflight_refused', side: first.side, step: first.step, status: first.status,
          preflight: session.preflight });
      }
    }
    for (const side of names) {
      let resolved;
      try {
        resolved = await resolve({ token: await signIns[side].token(), projectRef: refs[side], side, fetchImpl, sessionAttempts: SESSION_ATTEMPTS,
          ...(ca !== undefined ? { ca } : {}), checkSession, prepareSession: prepareSession ? dbUrl => prepareSession(dbUrl, side) : null, onRoleCreated: () => { created.push(side); } });
      } catch (error) {
        const code = sideError(error, side);
        // Which Supabase call failed (a fixed step word and the HTTP status), so the run log can say; never a value.
        const step = typeof error?.step === 'string' && /^[a-z_]{1,32}$/.test(error.step) ? error.step : undefined;
        const fromCode = /^management_http_([0-9]{3})$/.exec(error?.code || '');
        const status = Number.isInteger(error?.status) ? error.status : fromCode ? Number(fromCode[1]) : undefined;
        throw Object.assign(new Error(code), { code, side, ...(step ? { step } : {}), ...(status ? { status } : {}) });
      }
      if (resolved.ref !== refs[side]) fail('sealed_project_mismatch');
      endpoints[side] = { dbUrl: resolved.dbUrl, supabaseUrl: resolved.supabaseUrl, serviceRoleKey: resolved.serviceRoleKey, ref: resolved.ref };
    }
  } catch (error) {
    // Before the sign-ins are forgotten: the renewed refresh tokens go to the caller, who saves them in a new bundle.
    attachRenewed(error, { source: renewedSide(sides.source, sourceSignIn), ...(sameAccount || sourceOnly ? {} : { target: renewedSide(sides.target, targetSignIn) }) });
    await session.close();
    throw error;
  }
  return { ...endpoints, session };
}
