/**
 * Edge Function secret VALUES (opt-in). Runs inside the sealed copier, only when the customer ticked
 * "Also copy my secret values" (a sealed option the control plane cannot set) and gave tokens that may deploy Edge Functions
 * to the source.
 *
 * Supabase's management API never returns a secret's value (names and a digest only), but code running inside the project
 * can read its own environment. So the copier:
 *   1. works out which names need a value: names missing on the destination, or still holding the placeholder. A name the
 *      destination already holds with a DIFFERENT value is never overwritten (counted as `kept`);
 *   2. if there are any, deploys ONE small function into the source, guarded by a random one-time header value, with
 *      verify-JWT off so only that header opens it. It returns exactly the names asked for, nothing else;
 *   3. calls it once, then deletes it (always, also after an error) and proves by listing that it is gone;
 *   4. writes the values to the destination and proves each one arrived by comparing Supabase's own digest of the value
 *      on both sides.
 *
 * Values live in memory only for these few calls. Only counts and bounded codes leave this module: never names, values,
 * the function source or CLI output.
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { api, isReservedSecret, listFunctions, listSecrets, runCli, SECRET_PLACEHOLDER, MANAGEMENT_API } from './edge-functions.mjs';

const REF_RE = /^[a-z0-9]{20}$/;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
export const BRIDGE_PREFIX = 'pb-secret-bridge-';
/** Secrets are written to the destination this many at a time. */
export const WRITE_BATCH = 50;
/** A freshly deployed function can take a little while to answer. */
export const INVOKE_ATTEMPTS = 12;
export const INVOKE_WAIT_MS = 2500;
const sha256 = text => createHash('sha256').update(text).digest('hex');
const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };

/** The function source. The nonce is the only thing that opens it; it asks for names, never lists the environment. */
export function bridgeSource(nonce) {
  if (!/^[0-9a-f]{64}$/.test(nonce)) fail('secret_bridge_invalid_nonce');
  return `// Temporary PortaBase helper: reads the named secrets once for a copy, then PortaBase deletes this function.
const KEY = "${nonce}";
Deno.serve(async (req) => {
  if (req.method !== "POST" || req.headers.get("x-pb-bridge") !== KEY) return new Response("not found", { status: 404 });
  let names;
  try { names = (await req.json()).names; } catch { return new Response("bad request", { status: 400 }); }
  if (!Array.isArray(names) || names.length > 500) return new Response("bad request", { status: 400 });
  const values: Record<string, string> = {};
  for (const name of names) {
    if (typeof name !== "string" || /^SUPABASE_/i.test(name)) continue;
    const value = Deno.env.get(name);
    if (value !== undefined) values[name] = value;
  }
  return new Response(JSON.stringify({ values }), { headers: { "content-type": "application/json" } });
});
`;
}

/**
 * Which names get a value now. `created` = names this run just created as placeholders (always safe to fill);
 * a name already on the destination counts only if its digest says it still holds the placeholder.
 */
export function planValues(sourceSecrets, targetSecrets, created = []) {
  const there = new Map(targetSecrets.map(s => [s.name, s]));
  const justCreated = new Set(created);
  const placeholderDigest = sha256(SECRET_PLACEHOLDER);
  const names = [...new Set(sourceSecrets.map(s => s.name))].filter(name => !isReservedSecret(name) && NAME_RE.test(name)).sort();
  const srcDigest = new Map(sourceSecrets.map(s => [s.name, s.digest]));
  const fill = [], equal = [], kept = [];
  for (const name of names) {
    const t = there.get(name);
    if (!t || justCreated.has(name) || t.digest === placeholderDigest) fill.push(name);
    else if (t.digest && srcDigest.get(name) && t.digest === srcDigest.get(name)) equal.push(name);
    else kept.push(name);
  }
  return { names, fill, equal: equal.length, kept: kept.length, srcDigest };
}

async function invoke({ fetchImpl, ref, slug, nonce, names, sleep, attempts, waitMs }) {
  const url = `https://${ref}.supabase.co/functions/v1/${slug}`;
  for (let i = 0; i < attempts; i++) {
    let res = null;
    try {
      res = await fetchImpl(url, { method: 'POST', redirect: 'error',
        headers: { 'x-pb-bridge': nonce, 'Content-Type': 'application/json' }, body: JSON.stringify({ names }) });
    } catch { /* not up yet */ }
    if (res?.ok) {
      let json;
      try { json = await res.json(); } catch { fail('secret_bridge_invalid_response'); }
      if (!json || typeof json.values !== 'object' || json.values === null || Array.isArray(json.values)) fail('secret_bridge_invalid_response');
      return json.values;
    }
    // 404/5xx right after the deploy: the function is still starting. Anything else will not get better.
    if (res && ![404, 500, 502, 503, 504, 546].includes(res.status)) fail(`secret_bridge_http_${res.status}`);
    await res?.body?.cancel?.().catch?.(() => {});
    if (i + 1 < attempts) await sleep(waitMs);
  }
  fail('secret_bridge_unreachable');
}

/**
 * Early check, before anything is written: may the source token deploy Edge Functions? Asks Supabase to delete a helper that
 * never existed. A token without Edge Functions write is refused (401/403) at once; one with it gets 404 (nothing to
 * delete). Nothing is created, changed or deleted either way. Only a clear refusal stops the copy: any other answer is left
 * to the real step, which still fails closed.
 */
export async function checkBridgeAccess({ source, fetchImpl = globalThis.fetch, random = randomBytes }) {
  if (!REF_RE.test(source.ref)) fail('invalid_project_ref');
  const slug = `${BRIDGE_PREFIX}${random(6).toString('hex')}`;
  try {
    await api(fetchImpl, source.token, 'DELETE', `/v1/projects/${source.ref}/functions/${slug}`, null, 'secret_bridge_probe');
  } catch (error) {
    if (error?.status === 401 || error?.status === 403) fail('secret_bridge_forbidden');
  }
}

/** Delete the bridge and prove it is gone. A bridge that cannot be proven gone is a failure the customer is told about. */
async function removeBridge({ source, slug, fetchImpl, sleep = ms => new Promise(r => setTimeout(r, ms)) }) {
  // The proof is the LIST, not the delete call: a delete that errors (or says 404 because the function never deployed) is
  // fine when the list then shows no such function. Only a function still listed, or a list that cannot be read, is a failure.
  let deleteCode = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await api(fetchImpl, source.token, 'DELETE', `/v1/projects/${source.ref}/functions/${slug}`, null, 'secret_bridge_delete');
      deleteCode = null; break;
    } catch (error) {
      if (error?.status === 404) { deleteCode = null; break; }
      deleteCode = typeof error?.code === 'string' ? error.code : 'secret_bridge_delete_failed';
      if (attempt < 2) await sleep(1500);
    }
  }
  let left;
  for (let attempt = 0; ; attempt++) {
    try { left = await listFunctions({ token: source.token, ref: source.ref, fetchImpl }); break; } catch (error) {
      if (attempt >= 2) fail('secret_bridge_cleanup_failed', { cleanupDetail: typeof error?.code === 'string' ? error.code : 'list_failed' });
      await sleep(1500);
    }
  }
  if (left.some(fn => fn.slug === slug)) fail('secret_bridge_cleanup_failed', { cleanupDetail: deleteCode || 'still_listed' });
}

/**
 * @returns counts { requested, copied, equal, kept, missing, mismatched, bridge } (integers only).
 *   bridge: 'not_needed' | 'removed'. Throws a bounded code on any failure; a cleanup failure always wins.
 */
export async function copySecretValues({ source, target, created = [], workDir, cli = 'supabase', fetchImpl = globalThis.fetch,
  run = runCli, sleep = ms => new Promise(r => setTimeout(r, ms)), attempts = INVOKE_ATTEMPTS, waitMs = INVOKE_WAIT_MS,
  random = randomBytes }) {
  if (!REF_RE.test(source.ref) || !REF_RE.test(target.ref) || source.ref === target.ref) fail('invalid_project_ref');
  const plan = planValues(await listSecrets({ token: source.token, ref: source.ref, fetchImpl }),
    await listSecrets({ token: target.token, ref: target.ref, fetchImpl }), created);
  const counts = { requested: plan.names.length, copied: 0, equal: plan.equal, kept: plan.kept, missing: 0, mismatched: 0, bridge: 'not_needed' };
  if (!plan.fill.length) return counts; // nothing to read: the source is not touched at all

  const nonce = random(32).toString('hex');
  const slug = `${BRIDGE_PREFIX}${random(6).toString('hex')}`;
  let values = null, firstError = null;
  try {
    const dir = join(workDir, 'bridge');
    await mkdir(join(dir, 'supabase', 'functions', slug), { recursive: true });
    await writeFile(join(dir, 'supabase', 'functions', slug, 'index.ts'), bridgeSource(nonce), { mode: 0o600 });
    await run({ cli, cwd: dir, token: source.token, what: 'secret_bridge_deploy',
      args: ['functions', 'deploy', slug, '--project-ref', source.ref, '--use-api', '--no-verify-jwt'] });
    values = {};
    for (let i = 0; i < plan.fill.length; i += 500) {
      const part = await invoke({ fetchImpl, ref: source.ref, slug, nonce, names: plan.fill.slice(i, i + 500), sleep, attempts, waitMs });
      Object.assign(values, part);
    }
  } catch (error) { firstError = error; } finally {
    try { await removeBridge({ source, slug, fetchImpl, sleep }); counts.bridge = 'removed'; }
    catch (error) {
      counts.bridge = 'left_behind';
      // The cleanup failure wins, but the first problem is kept (a bounded code) so the sealed run log can say why the step failed.
      if (firstError?.code && typeof firstError.code === 'string') error.originalCode = firstError.code;
      if (typeof firstError?.cause === 'string') error.cause = firstError.cause;
      if (Number.isInteger(firstError?.exitCode)) error.exitCode = firstError.exitCode;
      firstError = error;
    }
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
  if (firstError) { values = null; throw Object.assign(firstError, { counts }); }

  const send = plan.fill.filter(name => typeof values[name] === 'string');
  counts.missing = plan.fill.length - send.length;
  for (let i = 0; i < send.length; i += WRITE_BATCH) {
    const batch = send.slice(i, i + WRITE_BATCH).map(name => ({ name, value: values[name] }));
    await api(fetchImpl, target.token, 'POST', `/v1/projects/${target.ref}/secrets`, batch, 'secrets_create');
  }
  // Proof: Supabase's digest of the value on the destination equals its digest on the source (else of what we read).
  const after = new Map((await listSecrets({ token: target.token, ref: target.ref, fetchImpl })).map(s => [s.name, s.digest]));
  for (const name of send) {
    const expected = plan.srcDigest.get(name) || sha256(values[name]);
    if (after.get(name) && after.get(name) === expected) counts.copied++; else counts.mismatched++;
  }
  values = null;
  return counts;
}

/** Counts only, each a safe integer (or the bounded bridge word). */
export function publicSecretValues(c) {
  if (!c || typeof c !== 'object') return null;
  const n = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
  return { requested: n(c.requested), copied: n(c.copied), equal: n(c.equal), kept: n(c.kept), missing: n(c.missing), mismatched: n(c.mismatched),
    bridge: ['not_needed', 'removed', 'left_behind'].includes(c.bridge) ? c.bridge : null };
}

/** The values step is complete when every name that needed a value arrived and matched, and no bridge is left. */
export function secretValuesComplete(c) {
  return Boolean(c) && c.bridge !== 'left_behind' && c.missing === 0 && c.mismatched === 0;
}

export { MANAGEMENT_API };
