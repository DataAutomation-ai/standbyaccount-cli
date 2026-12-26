/**
 * Edge Functions and their secrets (docs/FULL-PROJECT-COPY-PLAN.md). Runs inside the sealed copier.
 *
 * Functions: listed with the Management API; each one downloaded from the source and deployed to the destination with
 * the Supabase CLI (`--use-api`: unbundled and bundled on Supabase's side, no Docker), its "verify JWT" setting kept.
 * Verified by downloading the destination's copy back and comparing every file's SHA-256 with the source's (Supabase's
 * own bundle hash changes on every deploy, so it cannot prove a match).
 *
 * Secrets: values can never be read (the API returns names + a digest). Every source secret NAME is created on the
 * destination with a placeholder value, the restoration marker the customer replaces. Supabase's own SUPABASE_* names
 * are skipped (each project sets them itself). An existing destination secret is never overwritten.
 *
 * Only counts and bounded codes leave this module: never names, code, values or CLI output.
 */
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, rm } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { computeFunctionsGrandHash } from '../enclave-job/validation-receipt.mjs';

export const SECRET_PLACEHOLDER = 'PORTABASE-PLACEHOLDER-REPLACE-ME';
export const MANAGEMENT_API = 'https://api.supabase.com';
const SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const SECRET_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
const REF_RE = /^[a-z0-9]{20}$/;
/** Downloads and read-back checks run this many at once. */
export const FUNCTION_LANES = 4;
/** Deploys run one at a time: parallel deploys to one project were silently dropped by Supabase (live, 2026-11-12). */
export const DEPLOY_LANES = 1;
/** One CLI call may take this long before it is stopped. */
export const CLI_TIMEOUT_MS = 5 * 60_000;

const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };

/** Supabase sets these in every project itself; they are never copied or replaced. */
export const isReservedSecret = name => /^SUPABASE_/i.test(name);

/** Waits between rate-limit retries. Tests replace sleep. */
export const rateLimit = { tries: 6, maxWaitMs: 30_000, sleep: ms => new Promise(resolve => setTimeout(resolve, ms)) };
const retryAfterMs = value => {
  if (value == null) return 0;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, at - Date.now()) : 0;
};
const waitFor = (attempt, hint) => Math.min(rateLimit.maxWaitMs, Math.max(hint, 2000 * 2 ** attempt));

export async function api(fetchImpl, token, method, path, body, what) {
  let res;
  for (let attempt = 0; ; attempt++) {
    try {
      res = await fetchImpl(`${MANAGEMENT_API}${path}`, { method, headers: { Authorization: `Bearer ${token}`,
        Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    } catch { fail(`${what}_unreachable`); }
    // Supabase limits the Management API per token: a 429 means wait, not fail. Other errors are never retried here.
    if (res.status === 429 && attempt + 1 < rateLimit.tries) {
      try { await res.body?.cancel?.(); } catch { /* ignore */ }
      await rateLimit.sleep(waitFor(attempt, retryAfterMs(res.headers?.get?.('retry-after'))));
      continue;
    }
    break;
  }
  if (!res.ok) {
    // One fixed flag from Supabase's answer, never its text: Auth refuses an email setting that needs the customer's own mail
    // server with a 401 that is NOT a token problem ("Custom SMTP required…", seen 2026-11-24). Without this flag the screen
    // blamed the customer's sign-in for it.
    let detail = '';
    try { detail = String(await res.text()).slice(0, 2000); } catch { /* no body */ }
    fail(`${what}_http_${res.status}`, { status: res.status, ...(/custom smtp required/i.test(detail) ? { smtpRequired: true } : {}) });
  }
  let text;
  try { text = await res.text(); } catch { fail(`${what}_invalid_response`); }
  if (!text) return null; // e.g. 201 with an empty body (secrets create)
  try { return JSON.parse(text); } catch { fail(`${what}_invalid_response`); }
  return null;
}

/** The project's functions: slug and the settings a deploy must keep. */
export async function listFunctions({ token, ref, fetchImpl = globalThis.fetch }) {
  if (!REF_RE.test(ref)) fail('invalid_project_ref');
  const list = await api(fetchImpl, token, 'GET', `/v1/projects/${ref}/functions`, null, 'functions_list');
  if (!Array.isArray(list)) fail('functions_list_invalid_response');
  return list.map(fn => {
    if (typeof fn?.slug !== 'string' || !SLUG_RE.test(fn.slug)) fail('functions_list_invalid_response');
    return { slug: fn.slug, verifyJwt: fn.verify_jwt !== false };
  }).sort((a, b) => (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0));
}

/** Secret names (and Supabase's digest of each value, used only to tell "already set" apart). */
export async function listSecrets({ token, ref, fetchImpl = globalThis.fetch }) {
  if (!REF_RE.test(ref)) fail('invalid_project_ref');
  const list = await api(fetchImpl, token, 'GET', `/v1/projects/${ref}/secrets`, null, 'secrets_list');
  if (!Array.isArray(list)) fail('secrets_list_invalid_response');
  return list.map(s => {
    if (typeof s?.name !== 'string' || !SECRET_NAME_RE.test(s.name)) fail('secrets_list_invalid_response');
    // Supabase's own digest of the value (never the value): lets a copy be proven equal without reading it.
    return { name: s.name, digest: typeof s.value === 'string' && /^[0-9a-f]{64}$/i.test(s.value) ? s.value.toLowerCase() : null };
  });
}

/**
 * Which placeholders to create: every source name that is not Supabase's own and is not on the destination yet.
 * `names` is the full list of names the customer must fill in (for the sealed checklist), never sent in clear.
 */
export function planSecrets(sourceSecrets, targetSecrets) {
  const there = new Set(targetSecrets.map(s => s.name));
  const own = [...new Set(sourceSecrets.map(s => s.name))].sort();
  const names = own.filter(name => !isReservedSecret(name));
  const create = names.filter(name => !there.has(name));
  return { names, create, kept: names.length - create.length, reserved: own.length - names.length };
}

export async function createPlaceholders({ token, ref, names, fetchImpl = globalThis.fetch }) {
  if (!names.length) return;
  if (!REF_RE.test(ref)) fail('invalid_project_ref');
  for (const name of names) if (!SECRET_NAME_RE.test(name) || isReservedSecret(name)) fail('secrets_invalid_name');
  await api(fetchImpl, token, 'POST', `/v1/projects/${ref}/secrets`, names.map(name => ({ name, value: SECRET_PLACEHOLDER })), 'secrets_create');
}

/**
 * Run the Supabase CLI with only what it needs: the token for this one call, a private HOME, no telemetry. Output is
 * read only to know that it finished; it is never returned or logged (it can contain names and paths).
 */
/** A fixed word for why the CLI failed, read from the end of its output. The text itself is never kept. */
export function cliCause(tail, timedOut = false) {
  if (timedOut) return 'timeout';
  const s = String(tail || '');
  if (/429|rate.?limit|too many requests/i.test(s)) return 'rate_limited';
  if (/401|unauthori[sz]ed|invalid (access )?token|jwt/i.test(s)) return 'unauthorized';
  if (/403|forbidden|permission|not allowed|insufficient|privilege/i.test(s)) return 'forbidden';
  if (/404|not found/i.test(s)) return 'not_found';
  if (/docker/i.test(s)) return 'docker_needed';
  if (/bundl|eszip|import map|syntax|deno|module/i.test(s)) return 'bundle_failed';
  if (/\b5\d\d\b|internal server|bad gateway|unavailable/i.test(s)) return 'server_error';
  if (/network|dns|econn|etimedout|enotfound|socket|tls/i.test(s)) return 'network';
  return 'other';
}

export function runCli({ cli = 'supabase', args, token, cwd, timeoutMs = CLI_TIMEOUT_MS, spawnImpl = spawn, what = 'functions_cli' }) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnImpl(cli, args, { cwd, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: { PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin', HOME: cwd, SUPABASE_ACCESS_TOKEN: token,
          DO_NOT_TRACK: '1', SUPABASE_TELEMETRY_DISABLED: '1', NO_COLOR: '1' } });
    } catch { reject(Object.assign(new Error(`${what}_unavailable`), { code: `${what}_unavailable` })); return; }
    // Output is never returned or logged. Only its last 4 KB is tested for "rate limited", so a 429 can be waited out.
    let tail = '';
    const drain = stream => stream?.on?.('data', chunk => { tail = (tail + String(chunk)).slice(-4096); });
    drain(child.stdout); drain(child.stderr);
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* gone */ } }, timeoutMs);
    child.on('error', () => { clearTimeout(timer); reject(Object.assign(new Error(`${what}_unavailable`), { code: `${what}_unavailable` })); });
    child.on('close', status => {
      clearTimeout(timer);
      if (status === 0) resolve();
      else {
        const limited = /\b429\b|rate.?limit|too many requests/i.test(tail);
        const code = limited ? `${what}_rate_limited` : `${what}_failed`;
        reject(Object.assign(new Error(code), { code, cause: cliCause(tail, timedOut), exitCode: Number.isInteger(status) ? status : null }));
      }
    });
  });
}

/**
 * Early, read-only: does the Supabase CLI accept this access token? Lists the project's functions through the same CLI the copy
 * uses to download and deploy them. Run for a Supabase sign-in (OAuth), whose token the CLI might not take; a refusal then stops
 * the copy before anything is written. Output is never kept. Throws `functions_cli_check_failed` with a bounded cause word.
 */
export async function checkCliAccess({ token, ref, cli = 'supabase', workDir, run = runCli }) {
  if (!REF_RE.test(ref)) fail('invalid_project_ref');
  await mkdir(workDir, { recursive: true });
  try {
    await run({ cli, cwd: workDir, token, what: 'functions_cli_check', args: ['functions', 'list', '--project-ref', ref] });
  } finally { await rm(workDir, { recursive: true, force: true }).catch(() => {}); }
}

/** SHA-256 of every file under dir, by relative path (forward slashes), sorted. */
export async function hashTree(dir) {
  const out = [];
  const walk = async at => {
    let entries;
    try { entries = await readdir(at, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const path = join(at, entry.name);
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) out.push([relative(dir, path).split('\\').join('/'), createHash('sha256').update(await readFile(path)).digest('hex')]);
    }
  };
  await walk(dir);
  return out.sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

const sameTree = (a, b) => a.length > 0 && a.length === b.length && a.every(([p, h], i) => b[i][0] === p && b[i][1] === h);

async function lanes(items, n, work) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) { const item = items[next++]; await work(item); }
  }));
}

/**
 * Copy every Edge Function from source to destination and prove each one arrived identical.
 * source/target: { token, ref }. workDir: a private, empty scratch directory (deleted afterwards).
 * Returns counts only: { source, deployed, matched, settingsMatched, extraOnTarget }.
 */
export async function copyFunctions({ source, target, workDir, cli = 'supabase', fetchImpl = globalThis.fetch,
  run: runOnce = runCli, lanesN = FUNCTION_LANES, deployLanes = DEPLOY_LANES, onProgress = null, preload = null }) {
  const run = async options => {
    for (let attempt = 0; ; attempt++) {
      try { return await runOnce(options); } catch (error) {
        if (!String(error?.code).endsWith('_rate_limited') || attempt + 1 >= rateLimit.tries) throw error;
        await rateLimit.sleep(waitFor(attempt, 0));
      }
    }
  };
  const fns = await listFunctions({ token: source.token, ref: source.ref, fetchImpl });
  const counts = { source: fns.length, deployed: 0, matched: 0, settingsMatched: 0, extraOnTarget: 0 };
  if (!fns.length) {
    const empty = computeFunctionsGrandHash([]);
    counts.grandHash = { source: empty.grandHash, target: empty.grandHash, equal: true, count: 0, fileCount: 0, allEntrypointsValid: true };
    return counts;
  }
  // Live progress for the screen (owner 2026-11-24: the row said nothing, then the copy suddenly finished): the step and how many
  // functions have passed it. Numbers only; best effort, never stops the copy.
  const report = (stage, done) => { if (onProgress) try { onProgress({ stage, done, total: fns.length }); } catch { /* best effort */ } };
  const trees = new Map();
  const backTrees = new Map();
  let downloaded = 0;
  report('download', 0);
  try {
    await lanes(fns, lanesN, async fn => {
      const src = join(workDir, 'src', fn.slug);
      await mkdir(src, { recursive: true });
      // "Capsule, then Destination": the function's source comes out of the capsule (laid out as the CLI would download it).
      if (preload) await preload(fn.slug, src);
      else await run({ cli, cwd: src, token: source.token, what: 'functions_download',
        args: ['functions', 'download', fn.slug, '--project-ref', source.ref, '--use-api'] });
      const tree = await hashTree(join(src, 'supabase', 'functions'));
      if (!tree.length) fail('functions_download_empty');
      trees.set(fn.slug, tree);
      report('download', ++downloaded);
    });
    report('deploy', 0);
    await lanes(fns, deployLanes, async fn => {
      const src = join(workDir, 'src', fn.slug);
      await run({ cli, cwd: src, token: target.token, what: 'functions_deploy',
        args: ['functions', 'deploy', fn.slug, '--project-ref', target.ref, '--use-api', ...(fn.verifyJwt ? [] : ['--no-verify-jwt'])] });
      counts.deployed++;
      report('deploy', counts.deployed);
    });
    let checked = 0;
    report('verify', 0);
    // Proof: the destination's own copy, downloaded back, file for file.
    await lanes(fns, lanesN, async fn => {
      const back = join(workDir, 'back', fn.slug);
      await mkdir(back, { recursive: true });
      await run({ cli, cwd: back, token: target.token, what: 'functions_verify',
        args: ['functions', 'download', fn.slug, '--project-ref', target.ref, '--use-api'] });
      const backTree = await hashTree(join(back, 'supabase', 'functions'));
      backTrees.set(fn.slug, backTree);
      if (sameTree(trees.get(fn.slug), backTree)) counts.matched++;
      report('verify', ++checked);
    });
    const there = await listFunctions({ token: target.token, ref: target.ref, fetchImpl });
    const bySlug = new Map(there.map(fn => [fn.slug, fn]));
    for (const fn of fns) if (bySlug.get(fn.slug)?.verifyJwt === fn.verifyJwt) counts.settingsMatched++;
    const ours = new Set(fns.map(fn => fn.slug));
    counts.extraOnTarget = there.filter(fn => !ours.has(fn.slug)).length;
    const srcGrand = computeFunctionsGrandHash(fns.map(fn => ({ slug: fn.slug, verifyJwt: fn.verifyJwt === true, files: trees.get(fn.slug) || [] })));
    const dstGrand = computeFunctionsGrandHash(fns.map(fn => ({ slug: fn.slug, verifyJwt: bySlug.get(fn.slug)?.verifyJwt === true, files: backTrees.get(fn.slug) || [] })));
    counts.grandHash = {
      source: srcGrand.grandHash,
      target: dstGrand.grandHash,
      equal: srcGrand.grandHash === dstGrand.grandHash && srcGrand.allEntrypointsValid && dstGrand.allEntrypointsValid,
      count: srcGrand.count,
      fileCount: srcGrand.fileCount,
      allEntrypointsValid: srcGrand.allEntrypointsValid && dstGrand.allEntrypointsValid,
    };
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
  return counts;
}

/**
 * Secrets: placeholders for every name the destination lacks. Returns { counts, names } where `names` (the checklist)
 * must only ever leave the copier sealed to the customer's browser.
 */
export async function copySecretNames({ source, target, fetchImpl = globalThis.fetch }) {
  const plan = planSecrets(await listSecrets({ token: source.token, ref: source.ref, fetchImpl }),
    await listSecrets({ token: target.token, ref: target.ref, fetchImpl }));
  await createPlaceholders({ token: target.token, ref: target.ref, names: plan.create, fetchImpl });
  const after = new Set((await listSecrets({ token: target.token, ref: target.ref, fetchImpl })).map(s => s.name));
  const present = plan.names.filter(name => after.has(name)).length;
  return { counts: { source: plan.names.length, created: plan.create.length, kept: plan.kept, reserved: plan.reserved, present },
    names: plan.names, created: plan.create };
}

/**
 * Access check before anything is written (docs/FULL-PROJECT-COPY-PLAN.md): both projects' Edge Functions and
 * secrets must be readable with the given tokens (a refused one stops the copy with its code, e.g.
 * functions_list_http_403). Returns counts and the source's secret names (sealed to the browser only).
 */
export async function inspectProjects({ source, target, fetchImpl = globalThis.fetch }) {
  const [fns, there, secrets] = await Promise.all([listFunctions({ token: source.token, ref: source.ref, fetchImpl }),
    listFunctions({ token: target.token, ref: target.ref, fetchImpl }), listSecrets({ token: source.token, ref: source.ref, fetchImpl })]);
  await listSecrets({ token: target.token, ref: target.ref, fetchImpl });
  return { functions: fns.length, targetFunctions: there.length, secretNames: planSecrets(secrets, []).names };
}

/** Both parts must be complete for a copy to be called a Match. */
export function functionsComplete(fnCounts, secretCounts) {
  return fnCounts.matched === fnCounts.source && fnCounts.settingsMatched === fnCounts.source && fnCounts.deployed === fnCounts.source
    && secretCounts.present === secretCounts.source;
}
