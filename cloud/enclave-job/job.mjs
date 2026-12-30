/**
 * Portabase per-job enclave workload (Confidential Space).
 *
 *   PB_JOB_ID (tee-env, the only operator-settable value)
 *     -> default attestation token (audience https://sts.googleapis.com), the file
 *        the Confidential Space launcher writes and refreshes hourly
 *     -> STS exchange, audience = //iam.googleapis.com/…/pb-enclave/providers/attestation-verifier
 *     -> Secret Manager pb-job-<jobId> (readable only by principalSet attribute.job/<this digest>::<PB_JOB_ID>)
 *     -> mode smoke: POST {sha256, attestationToken} to the launcher's /result, where the
 *                    token is a CUSTOM-audience token (aud = launcher origin) with nonces
 *                    pb-job:<jobId> and pb-sha:<sha256>, so the launcher verifies the claims.
 *                    Cloud Run IAM: VM SA ID token in X-Serverless-Authorization.
 *        mode copy:  runFanoutCopy (streaming, zstd) incl. routine_fixup + db_verify,
 *                    POST progress (phase names) and finish (counts only) with the job token
 *     -> exit. tee-restart-policy=Never; maxRunDuration deletes the VM.
 *
 * Secrets live only in this process's memory: never in process.env, argv,
 * files, logs, callback bodies or error messages. The image sets
 * tee.launch_policy.log_redirect=never, so stdout never reaches Cloud Logging on
 * the production image; log lines are still built only from fixed event names,
 * validated ids, codes and numbers. The callback is the only output channel.
 */
import { runPing } from './ping.mjs';
import { answerLookup, parseLookup } from './lookups.mjs';
import { finishSignIn, rescueSession } from './signin-copy.mjs';
import { runnerIdentity } from '../runner/selfhost/provision.mjs';
import { assertTargetWritable, copyMarker, destinationReport, parseOAuthClient, parseSealedCopy, parseSignInSide, resolveSelection, SOURCE_SIZE_SQL, TARGET_PEEK_SQL } from './sealed-copy.mjs';
import { buildInventory, parsePickPayload, PICK_WAIT_MS } from '../../src/lib/object-picker.js';
import { sealToEnclave } from '../../src/lib/key-handoff.js';
import { buildConfirm, parseAck } from '../../src/lib/full-copy-confirm.js';
import { createHash, randomUUID } from 'node:crypto';
import { join as joinPath } from 'node:path';
import { createCapsuleStorageSampler } from '../runner/transfer-sample.mjs';
import { checkCliAccess, copyFunctions, copySecretNames, functionsComplete, inspectProjects } from '../runner/edge-functions.mjs';
import { destinationBlocks, fetchDestinationCapacity, UNVERIFIED_DESTINATION_BLOCKS } from '../../netlify/shared/destination-capacity.mjs';
import { checkBridgeAccess, copySecretValues, publicSecretValues, secretValuesComplete } from '../runner/secret-values.mjs';
import { copyVaultSecrets } from '../runner/vault-secrets.mjs';
import { copyProjectSettings, prepareWebhooks, publicSettings } from '../runner/project-settings.mjs';
import { validateElevatedKey } from '../../utility/supabase-keys.mjs';
import { assertPostgresCaReady } from '../runner/child-env.mjs';
import { setCurrentDatabaseUrl } from '../runner/live-credentials.mjs';
import { buildRunManifest, kmsWrapper, sealRunManifest, sealRunManifestWithRunnerKey, uploadSealedManifest } from '../runner/run-manifest.mjs';
import { encryptRunLog, generateRunnerKey, isRunnerKey, runnerKeyId } from '../../src/lib/runner-key.js';
import { preflightLines, publicRefused } from './signin-preflight.mjs';
import { failureOf, publicRunMode, runModeLine } from './failure-report.mjs';
import { capsuleSource, capsuleVault, capsuleVaults, connectStorage, fetchAndOpenCapsule, isCapsuleRoute, isRestoreRoute, listCapsules, makeCapsule, publicCapsule, renewableVault, requireCapsulePasswordFor, routeWritesTarget, scheduledStorageError, scheduledUploadError } from './capsule-job.mjs';
import { createEarlyTracker, enableExtensionsSql, EXTENSIONS_SOURCE_SQL, EXTENSIONS_TARGET_SQL, extensionsVerdict, parseExtensionReads, VECTOR_SOURCE_SQL, VECTOR_TARGET_SQL, vectorVerdict } from './early-tests.mjs';
import { applyDestClusterParams, DEST_PARAMS_SQL, evaluateDestCapacity, evaluateDestParams, SOURCE_OBJECT_COUNT_SQL, SOURCE_STORAGE_BYTES_SQL } from './dest-params.mjs';
import { TABLE_ROW_COUNTS_SQL } from './pg-restore-drill.mjs';
import { buildValidationBillOfLading } from './validation-receipt.mjs';
import { SCHEDULED_CAPSULE_ROUTE, SCHEDULED_CAPSULE_ROUTES, bundleAad, isSupportedBundleKmsKey, peekBundleVersion, kmsBundleUnwrapper, kmsBundleWrapper, openBundle, parseBundleContent, parseScheduleOption,
  readBundleObject, sealBundle, writeBundleObject } from './schedule-bundle.mjs';

export const POOL = 'pb-enclave';
export const PROVIDER = 'attestation-verifier';
/** Same as cloud/launcher (tests assert they match). Secret id pb-job-<id>, VM name pb-copy-<id>. */
export const JOB_ID_RE = /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])$/;
export const DEFAULT_STAGE_DIR = '/tmp/pb-stage';
const PROJECT_NUMBER_RE = /^[0-9]{6,20}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{32,256}$/;
const CODE_RE = /^[a-z0-9_]{1,64}$/;
const PHASE_RE = /^[a-z_]{1,32}$/;
const MAX_SECRET_BYTES = 64 * 1024;
const FINISH_ATTEMPTS = 6;
/** Supabase's temporary login lasts 5 minutes; asking every 3 keeps one always valid. */
export const LOGIN_RENEW_INTERVAL_MS = 3 * 60 * 1000;
/**
 * The first progress event is the control plane's first sign that this VM is running (it moves the job from
 * launching to running), so retry it (same eventId). It is not required: if it never lands the copy still runs
 * (start_unacked is logged), and the control plane keeps the job and lock while pb-launcher reports the VM exists.
 */
export const START_ATTEMPTS = 3;

const fail = code => { throw Object.assign(new Error(code), { code }); };
export const safeCode = error => (typeof error?.code === 'string' && CODE_RE.test(error.code) ? error.code : 'job_failed');

/** The provider's allowed audience: the launcher's default token is minted for it (Google docs, direct resource access). */
export const STS_AUDIENCE = 'https://sts.googleapis.com';
/** Written by the Confidential Space launcher before the container starts, refreshed hourly. */
export const DEFAULT_TOKEN_PATH = '/run/container_launcher/attestation_verifier_claims_token';
const METADATA_IDENTITY_URL = 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity';

/** STS `audience` for the token exchange (the provider resource, no scheme). */
export function providerResource(projectNumber) {
  if (!PROJECT_NUMBER_RE.test(String(projectNumber || ''))) fail('invalid_project_number');
  return `//iam.googleapis.com/projects/${projectNumber}/locations/global/workloadIdentityPools/${POOL}/providers/${PROVIDER}`;
}
export const secretVersionName = (projectNumber, jobId) => `projects/${projectNumber}/secrets/pb-job-${jobId}/versions/latest`;

/** Custom audience of the smoke attestation token: the callback's origin (the launcher URL). Never an STS audience. */
export function callbackAudience(callbackUrl) {
  const origin = new URL(callbackUrl).origin;
  if (/^https:\/\/sts\.google(apis)?\.com$/.test(origin)) fail('invalid_callback_url');
  return origin;
}
export const smokeNonces = (jobId, sha256) => [`pb-job:${jobId}`, `pb-sha:${sha256}`];

/** Read the launcher's default (STS-audience) token; it may appear a moment after start. */
export async function readDefaultToken({ readFile, path = DEFAULT_TOKEN_PATH, attempts = 5, sleep = ms => new Promise(r => setTimeout(r, ms)) }) {
  for (let attempt = 1; ; attempt++) {
    try {
      const token = String(await readFile(path, 'utf8')).trim();
      if (token.split('.').length === 3) return token;
    } catch { /* not there yet */ }
    if (attempt >= attempts) fail('attestation_unavailable');
    await sleep(2000);
  }
}

/** Google ID token of the VM service account (Cloud Run IAM for the launcher's /result). */
export async function metadataIdToken(audience, { fetchImpl = globalThis.fetch } = {}) {
  const response = await fetchImpl(`${METADATA_IDENTITY_URL}?audience=${encodeURIComponent(audience)}`,
    { headers: { 'Metadata-Flavor': 'Google' }, redirect: 'error' });
  if (!response.ok) fail('id_token_unavailable');
  const token = (await response.text()).trim();
  if (token.split('.').length !== 3) fail('id_token_unavailable');
  return token;
}

export function assertJobId(jobId) {
  if (typeof jobId !== 'string' || !JOB_ID_RE.test(jobId)) fail('invalid_job_id');
  return jobId;
}

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const onlyKeys = (value, allowed, code) => { if (Object.keys(value).some(key => !allowed.includes(key))) fail(code); };

function httpsUrl(value, code) {
  let url;
  try { url = new URL(value); } catch { fail(code); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) fail(code);
  return url.href;
}

/**
 * Supabase-only endpoint allowlist, shared with the control plane (netlify/shared/copy-precheck.mjs):
 *   supabaseUrl  https://<ref>.supabase.co  (no port, path, query, userinfo)
 *   dbUrl        postgres(ql)://…@db.<ref>.supabase.co  or  …@aws-N-<region>.pooler.supabase.com
 *                with user <role>.<ref>; port empty, 5432 or 6543
 * and the DB URL's project ref must equal the project URL's ref, so the DB that is
 * written is the same project the precheck inspected. Codes never carry values.
 */
export const SUPABASE_API_RE = /^([a-z0-9]{20})\.supabase\.co$/;
export const SUPABASE_DIRECT_RE = /^db\.([a-z0-9]{20})\.supabase\.co$/;
export const SUPABASE_POOLER_RE = /^aws-\d{1,2}-([a-z]+-[a-z]+-\d+)\.pooler\.supabase\.com$/;

/** Project ref of a DB URL: direct host db.<ref>, or pooler user <role>.<ref>. null if not a Supabase host. */
export function supabaseDbRef(db) {
  const direct = SUPABASE_DIRECT_RE.exec(db.hostname);
  if (direct) return direct[1];
  if (!SUPABASE_POOLER_RE.test(db.hostname)) return null;
  let user;
  try { user = decodeURIComponent(db.username); } catch { return null; }
  return /^[a-z_]{1,63}\.([a-z0-9]{20})$/.exec(user)?.[1] || null;
}

export function supabaseEndpoint(value, side) {
  const code = `invalid_${side}`;
  if (!isObject(value)) fail(code);
  onlyKeys(value, ['dbUrl', 'supabaseUrl', 'serviceRoleKey'], code);
  const { dbUrl, supabaseUrl, serviceRoleKey } = value;
  if (typeof dbUrl !== 'string' || dbUrl.length > 2048 || typeof supabaseUrl !== 'string' || supabaseUrl.length > 512) fail(code);
  let db, api;
  try { db = new URL(dbUrl); api = new URL(supabaseUrl); } catch { fail(code); }
  if (!['postgres:', 'postgresql:'].includes(db.protocol) || !['', '5432', '6543'].includes(db.port)) fail(code);
  if (api.protocol !== 'https:' || api.username || api.password || api.port || api.search || api.hash || api.pathname !== '/') fail(code);
  const ref = SUPABASE_API_RE.exec(api.hostname)?.[1];
  const dbRef = supabaseDbRef(db);
  if (!ref || !dbRef) fail(code);
  if (dbRef !== ref) fail(`${side}_project_mismatch`);
  if (typeof serviceRoleKey !== 'string' || serviceRoleKey.length < 20 || serviceRoleKey.length > 4096) fail(code);
  // Elevated key in either format: sb_secret_… or the legacy service_role JWT. A publishable / anon key is refused.
  if (!validateElevatedKey(serviceRoleKey).ok) fail(`${side}_key_wrong_type`);
  return { dbUrl, supabaseUrl: api.href, serviceRoleKey, ref };
}

function endpoint(value, side) {
  const { dbUrl, supabaseUrl, serviceRoleKey } = supabaseEndpoint(value, side);
  return { dbUrl, supabaseUrl, serviceRoleKey };
}

const stringList = (value, code) => {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 500 || value.some(item => typeof item !== 'string' || !item || item.length > 200)) fail(code);
  return value;
};

/**
 * Validate the secret payload written by the launcher. Unknown keys are refused
 * so nothing unreviewed can steer the job. Error codes never include values.
 */
export function parseJobSecret(text, jobId) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_SECRET_BYTES) fail('job_secret_invalid');
  let job;
  try { job = JSON.parse(text); } catch { fail('job_secret_invalid'); }
  if (!isObject(job) || job.version !== 1) fail('job_secret_invalid');
  onlyKeys(job, ['version', 'jobId', 'mode', 'jobToken', 'callbackUrl', 'source', 'target', 'options'], 'job_secret_unknown_key');
  if (job.jobId !== jobId) fail('job_id_mismatch');
  if (!['smoke', 'copy', 'sealed-copy', 'scheduled-copy'].includes(job.mode)) fail('invalid_mode');
  if (typeof job.jobToken !== 'string' || !TOKEN_RE.test(job.jobToken)) fail('invalid_job_token');
  const callbackUrl = job.callbackUrl === undefined || job.callbackUrl === null ? null : httpsUrl(job.callbackUrl, 'invalid_callback_url');
  // Smoke reports to the launcher's /result (the launcher stamps that URL); copy to the control plane.
  if (!callbackUrl) fail('invalid_callback_url');
  const out = { jobId, mode: job.mode, jobToken: job.jobToken, callbackUrl };
  if (job.mode === 'smoke') return out;
  if (job.mode === 'sealed-copy' || job.mode === 'scheduled-copy') return parseSealedJob(job, out);
  const options = job.options === undefined ? {} : job.options;
  if (!isObject(options)) fail('invalid_options');
  onlyKeys(options, ['excludeTables', 'excludeBuckets', 'excludeObjects', 'copiers', 'cleanTarget', 'confirmTarget', 'maxDumpBytes', 'storageMode', 'manifest'], 'invalid_options');
  if (options.manifest !== undefined) {
    const m = options.manifest;
    if (!isObject(m) || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(m.bucket || '') || !/^manifests\/[0-9a-f]{32}\/[a-z0-9-]{3,40}\.json\.gz\.enc$/.test(m.object || '')
      || !/^projects\/[a-z0-9-]+\/locations\/[a-z0-9-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+$/.test(m.kmsKey || '')) fail('invalid_options');
  }
  // storageMode: 'full' | 'incremental'. Absent = 'full' (control planes before the choice existed sent none;
  // the control plane now always sends one). runEnclaveJob refuses incremental (see there).
  if (options.storageMode !== undefined && !['full', 'incremental'].includes(options.storageMode)) fail('invalid_options');
  if (options.maxDumpBytes !== undefined && !(Number.isSafeInteger(options.maxDumpBytes) && options.maxDumpBytes > 0)) fail('invalid_options');
  if (options.copiers !== undefined && ![4, 8, 16].includes(options.copiers)) fail('invalid_options');
  if (options.cleanTarget !== undefined && typeof options.cleanTarget !== 'boolean') fail('invalid_options');
  if (options.confirmTarget !== undefined && (typeof options.confirmTarget !== 'string' || !/^[a-z0-9]{20}$/.test(options.confirmTarget))) fail('invalid_options');
  return {
    ...out,
    source: endpoint(job.source, 'source'),
    target: endpoint(job.target, 'target'),
    options: {
      excludeTables: stringList(options.excludeTables, 'invalid_options'),
      excludeBuckets: stringList(options.excludeBuckets, 'invalid_options'),
      excludeObjects: stringList(options.excludeObjects, 'invalid_options'),
      copiers: options.copiers ?? 8,
      cleanTarget: options.cleanTarget === true,
      confirmTarget: options.confirmTarget ?? null,
      maxDumpBytes: options.maxDumpBytes ?? null,
      storageMode: options.storageMode ?? 'full',
      manifest: options.manifest ?? null,
    },
  };
}

/**
 * Sealed copy job from the launcher: no credentials and no selection (those arrive sealed from the customer's
 * browser through the relay). Only the hand-off address, limits and the run record target.
 */
function parseSealedJob(job, out) {
  if (job.source !== undefined || job.target !== undefined) fail('job_secret_unknown_key');
  const scheduled = job.mode === 'scheduled-copy';
  const options = isObject(job.options) ? job.options : fail('invalid_options');
  onlyKeys(options, ['handoff', 'maxDumpBytes', 'storageMode', 'copiers', 'manifest', 'expectRefs', 'oauth', 'oauthTarget', 'schedule', 'selectionStore', 'storageClients', 'managedVault', 'ping'], 'invalid_options');
  // Daily ping: a scheduled job that only asks both databases a few fixed read-only questions. Never together with a live copy.
  if (options.ping !== undefined && typeof options.ping !== 'boolean') fail('invalid_options');
  const ping = options.ping === true;
  if (ping && !scheduled) fail('ping_needs_schedule');
  const storageClients = parseStorageClients(options.storageClients);
  // Sign-in copies: our OAuth client, so this copier (and only an attested one: the job secret) can finish the sign-in.
  // `oauth` is the SOURCE's app (read-only); `oauthTarget` is the DESTINATION's app (write). Both or neither, and never the
  // same app: one app for both sides is what offered the source organisation the write app's consent screen.
  const oauthSource = options.oauth === undefined ? null : parseOAuthClient(options.oauth);
  const oauthTarget = options.oauthTarget === undefined ? null : parseOAuthClient(options.oauthTarget);
  if ((oauthSource === null) !== (oauthTarget === null)) fail('invalid_options');
  if (oauthSource && oauthSource.clientId === oauthTarget.clientId) fail('invalid_options');
  const oauth = oauthSource;
  const refs = options.expectRefs;
  const refOrNull = v => (v === null ? true : /^[a-z0-9]{20}$/.test(v || ''));
  if (!isObject(refs) || Object.keys(refs).length !== 2 || !Object.hasOwn(refs, 'source') || !Object.hasOwn(refs, 'target')) fail('invalid_options');
  if (scheduled) {
    // A capsule-only schedule has no destination (target: null); its sealed bundle must agree. A ping needs both.
    if (!/^[a-z0-9]{20}$/.test(refs.source || '') || !refOrNull(refs.target) || (ping && refs.target === null)) fail('invalid_options');
  } else if (!refOrNull(refs.source) || !refOrNull(refs.target)) {
    fail('invalid_options');
  }
  // Scheduled copies (docs/SCHEDULER-PLAN.md): where the sealed sign-in bundle is read from and written to.
  // A scheduled run has no browser: no hand-off, the bundle instead, and it needs our OAuth client to refresh.
  const schedule = options.schedule === undefined ? null : parseScheduleOption(options.schedule, out.jobId, { scheduled });
  if (scheduled) {
    if (!schedule || !oauth || options.handoff !== undefined) fail('invalid_options');
    return { ...out, handoff: null, expectRefs: { source: refs.source, target: refs.target }, oauth, oauthTarget, schedule, storageClients, ...(ping ? { ping: true } : {}), ...sealedJobOptions(options) };
  }
  const handoff = options.handoff;
  if (!isObject(handoff)) fail('invalid_options');
  onlyKeys(handoff, ['relayUrl', 'runId'], 'invalid_options');
  const relayUrl = httpsUrl(handoff.relayUrl, 'invalid_options');
  if (typeof handoff.runId !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(handoff.runId)) fail('invalid_options');
  // Only a sign-in copy can start a schedule (a pasted key is not a lasting sign-in).
  if (schedule && !oauth) fail('invalid_options');
  return { ...out, handoff: { relayUrl, runId: handoff.runId }, expectRefs: { source: refs.source, target: refs.target }, oauth, oauthTarget, schedule, storageClients, ...sealedJobOptions(options) };
}

/** Our storage OAuth apps (control plane storageClientsFor): { 'google-drive'|'dropbox'|'onedrive': { clientId, clientSecret } }, or null. */
export function parseStorageClients(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isObject(raw)) fail('invalid_options');
  onlyKeys(raw, ['google-drive', 'dropbox', 'onedrive'], 'invalid_options');
  const out = {};
  for (const [provider, client] of Object.entries(raw)) {
    if (!isObject(client)) fail('invalid_options');
    onlyKeys(client, ['clientId', 'clientSecret'], 'invalid_options');
    const ok = v => typeof v === 'string' && v.length >= 8 && v.length <= 256 && /^[\x21-\x7e]+$/.test(v);
    if (!ok(client.clientId) || !ok(client.clientSecret)) fail('invalid_options');
    out[provider] = { clientId: client.clientId, clientSecret: client.clientSecret };
  }
  return Object.freeze(out);
}

function sealedJobOptions(options) {
  if (options.storageMode !== undefined && !['full', 'incremental'].includes(options.storageMode)) fail('invalid_options');
  if (options.maxDumpBytes !== undefined && !(Number.isSafeInteger(options.maxDumpBytes) && options.maxDumpBytes > 0)) fail('invalid_options');
  if (options.copiers !== undefined && ![4, 8, 16].includes(options.copiers)) fail('invalid_options');
  if (options.manifest !== undefined) {
    const m = options.manifest;
    if (!isObject(m) || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(m.bucket || '') || !/^manifests\/[0-9a-f]{32}\/[a-z0-9-]{3,40}\.json\.gz\.enc$/.test(m.object || '')
      || !/^projects\/[a-z0-9-]+\/locations\/[a-z0-9-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+$/.test(m.kmsKey || '')) fail('invalid_options');
  }
  const selectionStore = options.selectionStore === undefined ? null : parseSelectionStore(options.selectionStore);
  let managedVault = null;
  if (options.managedVault !== undefined) {
    const mv = options.managedVault;
    if (!isObject(mv) || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(mv.bucket || '') || !/^[a-z]{2}-[a-z]+-\d$/.test(mv.region || '')
      || !/^vaults\/[0-9a-f]{32}\/$/.test(mv.prefix || '')) fail('invalid_options');
    managedVault = { bucket: mv.bucket, region: mv.region, prefix: mv.prefix };
  }
  return { options: {
    excludeTables: [], excludeBuckets: [], excludeObjects: [], copiers: options.copiers ?? 8, cleanTarget: false, confirmTarget: null,
    maxDumpBytes: options.maxDumpBytes ?? null, storageMode: options.storageMode ?? 'full', manifest: options.manifest ?? null, selectionStore, managedVault } };
}

/** selections/<32 hex: account hash>/<job id>.selection */
export const SELECTION_OBJECT_RE = /^selections\/[0-9a-f]{32}\/(cp-[a-z0-9]{8,40})\.selection$/;
/**
 * Where the customer's picks are kept (docs/OBJECT-PICKER-PLAN.md): sealed here with a fresh key wrapped by the same
 * KMS key as schedule bundles (only published copier images can use it). Not secret itself; checked strictly.
 */
export function parseSelectionStore(value) {
  if (!isObject(value)) fail('invalid_options');
  onlyKeys(value, ['bucket', 'kmsKey', 'writeObject'], 'invalid_options');
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(value.bucket || '')
    || !isSupportedBundleKmsKey(value.kmsKey)
    || !SELECTION_OBJECT_RE.test(value.writeObject || '')) fail('invalid_options');
  return { bucket: value.bucket, kmsKey: value.kmsKey, writeObject: value.writeObject };
}

export const selectionAad = ({ jobId, sourceRef }) => `pb-selection:v1:${jobId}:${sourceRef}`;

/**
 * Seal the customer's picks and write them (create-only) where the control plane said. Never throws, never logs
 * content: the copy goes ahead either way, and the result says whether it was saved.
 */
export async function saveSelection({ job, sourceRef, selection, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore = null, log }) {
  try {
    const store = job.options.selectionStore;
    if (!store) return null;
    const write = SELECTION_OBJECT_RE.exec(store.writeObject);
    if (!write || write[1] !== job.jobId) fail('invalid_options');
    const aad = selectionAad({ jobId: job.jobId, sourceRef });
    if (bundleStore) {
      const text = await sealBundle({ v: 1, jobId: job.jobId, source: sourceRef, selection }, { kmsKey: store.kmsKey, aad },
        { generateKey: a => bundleStore.generateKey(store.kmsKey, a) });
      await bundleStore.writeObject(text, { bucket: store.bucket, object: store.writeObject });
    } else {
      const token = await exchangeToken(await getDefaultToken(), provider);
      const text = await sealBundle({ v: 1, jobId: job.jobId, source: sourceRef, selection }, { kmsKey: store.kmsKey, aad },
        { wrapKey: kmsBundleWrapper({ kmsKey: store.kmsKey, token, fetchImpl }) });
      await writeBundleObject(text, { bucket: store.bucket, object: store.writeObject }, { token, fetchImpl });
    }
    log(logLine({ event: 'selection_saved', jobId: job.jobId }));
    return true;
  } catch (error) {
    log(logLine({ event: 'selection_save_failed', jobId: job.jobId, code: safeCode(error) }));
    return false;
  }
}

/**
 * The job spec this copier attests (its hash is a nonce in the attestation token): the browser refuses to seal
 * unless it is exactly this job id and these two projects.
 */
export function sealedAttestedJob(jobId, refs) {
  return { version: 1, type: 'sealed-copy', config: { jobId, source: refs.source, target: refs.target }, payload: {} };
}

/**
 * Fill a sealed job from what the customer sealed: endpoints, the overwrite choice (bound to the destination's
 * own ref), and the exclusion rules resolved against the source's real tables and buckets.
 */
export async function applySealedCopy(job, secrets, { listSource, checkTarget, resolveSignIn = null, earlySignIns = null, pick = null, inspect = null, onTest = null, peek = null, vector = null, extensions = null, destCapacity = null, destParams = null, storage = null, selfHost = null }) {
  const sealed = parseSealedCopy(secrets);
  // Storage capsules (owner 2026-11-24, strategies B, C and D): refused before anything is read when this copier cannot store one
  // (no storage connector given) or the page sent no single supported storage place. Any other route is refused as before.
  if (sealed.route && sealed.route !== 'direct' && !isCapsuleRoute(sealed.route)) fail('route_not_available');
  // Encrypted capsules (owner 2026-11-27): no capsule password, no capsule. Checked first, before anything is read, built or stored.
  requireCapsulePasswordFor(sealed.route, sealed.capsulePassword);
  if (isCapsuleRoute(sealed.route)) { if (!storage) fail('capsule_unavailable'); capsuleVault(sealed); }
  let session = null;
  if (sealed.signIn) {
    // Live sign-ins: finished here, used only for the two refs the control plane locked.
    // Substitute any side that was already exchanged immediately inside the enclave during the handoff wait.
    const sides = { ...sealed.signIn };
    for (const s of ['source', 'target']) {
      if (sides[s]?.preExchanged === true) {
        if (!earlySignIns?.[s]) fail('signin_exchange_failed');
        sides[s] = { liveSignIn: earlySignIns[s] };
      } else if (sides[s]?.code && earlySignIns?.[s]) {
        // Fallback: if the enclave already exchanged this side's one-time OAuth code via earlySignIn
        // (e.g. browser missed the relay ack and sent the raw code), reuse the live token instead of re-exchanging a consumed code.
        sides[s] = { liveSignIn: earlySignIns[s] };
      }
    }
    // Resolve effective source/target refs: pinned launch refs take precedence (never overridable),
    // while open-slot VMs (expectRefs.source/target === null) bind the customer's sealed choice here.
    const pinnedSrc = job.expectRefs?.source || null;
    const pinnedDst = job.expectRefs?.target || null;
    if (pinnedSrc && sealed.sourceRef && sealed.sourceRef !== pinnedSrc) fail('sealed_project_mismatch');
    if (pinnedDst && sealed.targetRef && sealed.targetRef !== pinnedDst) fail('sealed_project_mismatch');
    const effSource = pinnedSrc || sealed.sourceRef || null;
    const route = sealed.route || 'direct';
    const sourceOnly = route === 'vault-only' && !sides.target;
    const effTarget = sourceOnly ? null : pinnedDst || sealed.targetRef || sealed.selfHost?.ref || null;
    if (sealed.selfHost) {
      if (!selfHost) fail('selfhost_unavailable');
      if (effTarget !== sealed.selfHost.ref) fail('sealed_project_mismatch');
    }
    if (route !== 'capsule-restore' && !effSource) fail('invalid_sealed_copy');
    if (route !== 'vault-only' && !effTarget) fail('invalid_sealed_copy');
    if (effSource && effTarget && effSource === effTarget) fail('target_is_source');
    const effRefs = { source: effSource, target: effTarget };
    const jobWithRefs = { ...job, expectRefs: effRefs };
    // An OAuth client is needed only to finish a live sign-in; Personal Access Tokens need none.
    const allPat = sides.source?.pat !== undefined && (sourceOnly || sealed.selfHost || sides.target?.pat !== undefined || sides.target?.sameAs === 'source');
    if ((!job.oauth && !allPat) || !resolveSignIn || !job.expectRefs) fail('signin_unavailable');
    const resolved = await resolveSignIn({ sides, refs: sealed.selfHost ? { source: effSource, target: null } : effRefs, client: job.oauth, targetClient: job.oauthTarget });
    session = resolved.session;
    try {
      sealed.source = supabaseEndpoint({ dbUrl: resolved.source.dbUrl, supabaseUrl: resolved.source.supabaseUrl, serviceRoleKey: resolved.source.serviceRoleKey }, 'source');
      sealed.target = resolved.target ? supabaseEndpoint({ dbUrl: resolved.target.dbUrl, supabaseUrl: resolved.target.supabaseUrl, serviceRoleKey: resolved.target.serviceRoleKey }, 'target') : null;
      if (sealed.selfHost) {
        // The source is proven readable before a server is paid for.
        const host = await selfHost({ config: sealed.selfHost, sourceDbUrl: sealed.source.dbUrl });
        sealed.target = host.endpoint;
        session = withSelfHost(session, host);
      }
      return await applyEndpoints(jobWithRefs, sealed, { listSource, checkTarget, session, pick, inspect, onTest, peek, vector, extensions, destParams, storage });
    } catch (error) { await session.close(); throw error; }
  }
  return applyEndpoints(job, sealed, { listSource, checkTarget, session, pick, inspect, onTest, peek, vector, extensions, destParams, storage });
}

/** The source's session plus the new server: its password never changes, and closing also ends the runner's access to it. */
export function withSelfHost(session, host) {
  return { ...session, selfHost: host, signIns: session.signIns, preflight: session.preflight,
    /** A schedule keeps the source sign-in and this server's own login. */
    refreshTokens() { const kept = session.refreshTokens?.(); return kept?.source ? { source: kept.source, target: { selfHost: host.saved() } } : null; },
    async renew() { const next = await session.renew(); return next?.source ? { source: next.source, target: host.password } : null; },
    async close() { try { await host.finish(); } finally { await session.close(); } } };
}

async function applyEndpoints(job, sealed, { listSource, checkTarget, session, pick = null, inspect = null, onTest = null, peek = null, vector = null, extensions = null, destParams = null, storage = null }) {
  const route = sealed.route || 'direct';
  requireCapsulePasswordFor(route, sealed.capsulePassword);
  // Storage Capsule Only (B) never reads or writes the destination: its checks are skipped, not run.
  const writesTarget = routeWritesTarget(route);
  // The control plane locked these two projects; keys for any other project are refused before anything is read.
  if (job.expectRefs && (sealed.source.ref !== job.expectRefs.source || (sealed.target && sealed.target.ref !== job.expectRefs.target))) fail('sealed_project_mismatch');
  // No server precheck in a sealed copy: the copier itself decides, read-only, before anything is written (the control
  // plane then records 0 GB and an untouched target). First copy: the destination must be empty. Later copies: only a
  // destination carrying PortaBase's label for this same source, and only with "allow overwrite".
  // Checked before the customer is asked to pick, so nobody picks for a copy that cannot go ahead.
  if (!checkTarget) fail('sealed_copy_unavailable');
  // Keys pasted instead of a Supabase sign-in: there is no sign-in to test.
  if (!session) { onTest?.('source_signin', 'skipped'); onTest?.('target_signin', 'skipped'); }
  let targetCounts = null, mode = 'blank';
  const typed = writesTarget && sealed.confirm === true && Boolean(peek) && Boolean(session?.signIns) && Boolean(pick);
  if (!writesTarget) { onTest?.('destination', 'skipped'); onTest?.('dest_capacity', 'skipped'); onTest?.('dest_params', 'skipped'); onTest?.('vector', 'skipped'); onTest?.('extensions', 'skipped'); }
  else {
  onTest?.('destination', 'running');
  targetCounts = await checkTarget(sealed.target.dbUrl);
  // What the destination holds, as plain numbers: so a refusal says how much is in the way.
  const held = { tables: targetCounts?.relations, users: targetCounts?.users, buckets: targetCounts?.buckets, files: targetCounts?.objects };
  // The typed question ("allow override space <destination ID>") needs the sealed window and this copier's own sign-in to show
  // the destination first. Without them the older rule stands: only an empty destination, or an earlier copy of this same source.
  try {
    mode = assertTargetWritable(targetCounts, { sourceRef: sealed.source.ref, targetRef: sealed.target.ref, allowOverwrite: sealed.allowOverwrite, ask: sealed.confirm === true, typed });
  } catch (error) { onTest?.('destination', 'fail', { code: error?.code, counts: held }); throw error; }
  // Not empty is not a failure: the page shows it yellow, "Content detected"; an earlier copy of this source is named as such.
  onTest?.('destination', 'pass', { counts: held, ...(mode === 'update' || mode === 'update-ask' ? { code: 'earlier_copy' } : mode === 'blank' ? {} : { code: 'content_detected' }) });
  if (typeof destCapacity === 'function') {
    onTest?.('dest_capacity', 'running');
    let capVerdict;
    try {
      capVerdict = await destCapacity({
        sourceDbUrl: sealed.source?.dbUrl || null,
        targetRef: sealed.target.ref,
        targetToken: session?.signIns?.target ? await session.signIns.target.token().catch(() => null) : null,
        scrubDestination: mode === 'scrub' || mode === 'update' || mode === 'update-ask' || mode === 'override-ask',
      });
    } catch {
      capVerdict = { ok: true, code: 'capacity_unverified', metrics: null };
    }
    if (capVerdict && capVerdict.ok === false) {
      onTest?.('dest_capacity', 'fail', { code: capVerdict.code || 'destination_disk_short', ...(capVerdict.metrics ? { capacity: capVerdict.metrics } : {}) });
      fail(capVerdict.code || 'destination_disk_short');
    }
    onTest?.('dest_capacity', 'pass', { code: capVerdict?.code || 'capacity_ok', ...(capVerdict?.metrics ? { capacity: capVerdict.metrics } : {}) });
  } else {
    onTest?.('dest_capacity', 'skipped');
  }
  if (typeof destParams === 'function') {
    onTest?.('dest_params', 'running');
    try {
      const dp = await destParams({
        sourceDbUrl: sealed.source?.dbUrl || null,
        targetDbUrl: sealed.target.dbUrl,
        targetRef: sealed.target.ref,
        targetToken: session?.signIns?.target ? await session.signIns.target.token().catch(() => null) : null,
        isBlank: mode === 'blank',
      });
      onTest?.('dest_params', 'pass', {
        code: dp?.adjustments?.length ? 'dest_params_adjusted' : 'dest_params_ok',
        ...(dp?.adjustments?.length ? { params: dp.adjustments } : {}),
      });
    } catch {
      onTest?.('dest_params', 'pass', { code: 'dest_params_unverified' });
    }
  } else {
    onTest?.('dest_params', 'skipped');
  }
  }
  const update = mode === 'update' || mode === 'update-ask' || mode === 'override-ask';
  // Auto-enable (owner 2026-11-24): the checks only list what to turn on; it is turned on after every check passed, as the first write.
  const autoEnable = sealed.autoExtensions === true;
  const enable = [];
  // Supabase Vector (owner rule 2026-11-24), read-only, before the customer is asked anything: vector data in the source needs
  // pgvector turned on in the destination. A read that fails stops the copy (fail closed), it is never guessed.
  if (vector && writesTarget) {
    onTest?.('vector', 'running');
    let verdict;
    try { verdict = vectorVerdict(await vector({ sourceDbUrl: sealed.source.dbUrl, targetDbUrl: sealed.target.dbUrl }), { autoEnable }); }
    catch (error) { onTest?.('vector', 'fail', { code: 'vector_check_failed' }); throw Object.assign(error instanceof Error ? error : new Error('vector_check_failed'), { code: error?.code || 'vector_check_failed' }); }
    onTest?.('vector', verdict.status, { code: verdict.code });
    if (verdict.status === 'fail') fail(verdict.code);
    if (verdict.enable) enable.push(...verdict.enable);
  }
  // Extension Match (owner 2026-11-24), read-only: every extension the source uses must be turned on in the destination; one that is
  // on but unused is a yellow recommendation (it may hold data on the next copy). Fails closed on a read that does not work.
  if (extensions && writesTarget) {
    onTest?.('extensions', 'running');
    let verdict;
    try { verdict = extensionsVerdict(await extensions({ sourceDbUrl: sealed.source.dbUrl, targetDbUrl: sealed.target.dbUrl }), { autoEnable }); }
    catch (error) { onTest?.('extensions', 'fail', { code: 'extensions_check_failed' }); throw Object.assign(error instanceof Error ? error : new Error('extensions_check_failed'), { code: error?.code || 'extensions_check_failed' }); }
    onTest?.('extensions', verdict.status, { code: verdict.code, ...(verdict.names ? { names: verdict.names } : {}) });
    if (verdict.status === 'fail') fail(verdict.code);
    if (verdict.enable) enable.push(...verdict.enable);
  }
  // Cloud storage (capsule routes): the storage sign-in is finished and checked now, read-only, before the customer is asked anything.
  let capsuleStorage = null;
  let capsuleExtraStorages = [];
  if (isCapsuleRoute(route)) {
    onTest?.('storage', 'running');
    try {
      const allVaults = capsuleVaults(sealed);
      const connected = [];
      for (const v of allVaults) connected.push(await storage(v));
      capsuleStorage = connected[0];
      capsuleExtraStorages = connected.slice(1);
    }
    catch (error) { onTest?.('storage', 'fail', { code: typeof error?.code === 'string' ? error.code : 'capsule_storage_unreachable' }); throw error; }
    onTest?.('storage', 'pass', capsuleStorage.check === 'write_only' ? { code: 'storage_write_only' } : {});
  } else onTest?.('storage', 'skipped');
  // The checklist is about writing into a destination: a capsule-only run has none.
  if (!writesTarget) sealed.confirm = false;
  if (sealed.pick || sealed.confirm) {
    // Object picker (docs/OBJECT-PICKER-PLAN.md): the customer chooses here, from the list this copier reads.
    // Full project copy (docs/FULL-PROJECT-COPY-PLAN.md): access to both projects' Edge Functions and secrets is
    // checked first, then the customer ticks every item that cannot be copied. Nothing is written before.
    if (!pick) fail('pick_unavailable');
    let confirm = null;
    if (sealed.confirm) {
      if (!session?.signIns || !inspect) fail('confirm_unavailable');
      onTest?.('access', 'running');
      confirm = await inspect({ tokens: { source: await session.signIns.source.token(), target: await session.signIns.target.token() },
        refs: { source: sealed.source.ref, target: sealed.target.ref } });
      onTest?.('access', 'pass');
    }
    const picked = await pick({ dbUrl: sealed.source.dbUrl, sourceRef: sealed.source.ref, targetRef: sealed.target?.ref ?? null, confirm, withInventory: sealed.pick === true,
      overwriteNeeded: mode === 'update-ask',
      // What the destination holds and whether the source fits: read here, read-only, shown before the customer confirms.
      destination: typed ? await peek({ counts: targetCounts, sourceDbUrl: sealed.source.dbUrl, targetDbUrl: sealed.target.dbUrl,
        targetToken: await session.signIns.target.token(), targetRef: sealed.target.ref, sourceRef: sealed.source.ref }) : null });
    // Belt and braces: parseAck already refused an acknowledgement without the exact words.
    if (mode === 'override-ask' && picked.override !== true) fail('override_not_confirmed');
    sealed.selection = picked.parsed;
    sealed.rawSelection = picked.selection;
  }
  // Supabase's temporary database logins last 5 minutes, and the customer may take up to 10 to answer the checklist or the picker. Renew
  // them now, before the next database read (a run on 2026-11-23 waited 9.5 minutes and its next read failed with psql exit 2).
  if (session?.renew && (sealed.pick || sealed.confirm)) {
    const next = await session.renew().catch(() => null);
    if (!next?.source || (sealed.target && !next.target)) fail('signin_renew_failed');
    for (const [dbUrl, password] of [[sealed.source.dbUrl, next.source], ...(sealed.target ? [[sealed.target.dbUrl, next.target]] : [])]) {
      const url = new URL(dbUrl);
      url.password = encodeURIComponent(password);
      setCurrentDatabaseUrl(dbUrl, url.href);
    }
  }
  const lists = await listSource(sealed.source.dbUrl);
  const sourceTables = Array.isArray(lists?.tables) ? lists.tables.filter(t => typeof t === 'string') : fail('source_lists_unavailable');
  const sourceBuckets = Array.isArray(lists?.buckets) ? lists.buckets.filter(b => typeof b === 'string') : fail('source_lists_unavailable');
  const excluded = resolveSelection(sealed.selection, { sourceTables, sourceBuckets });
  // The database mode can come with the rules or as the sealed box's own field: the two must not disagree.
  if (excluded.dumpMode && sealed.dumpMode && excluded.dumpMode !== sealed.dumpMode) fail('invalid_sealed_copy');
  const dumpMode = excluded.dumpMode || sealed.dumpMode || null;
  // Rules that arrive later (the picker, a schedule bundle) are held to the same rule as the sealed box: no data-only run.
  if (dumpMode === 'data-only') fail('data_only_not_available');
  // A capsule-only schedule must be able to run with nobody there. Say so now, not at 2 a.m.: a storage sign-in that cannot be
  // renewed, or more than one storage place, stops before anything is built.
  if (route === 'vault-only' && sealed.keepSignIn === true) {
    if ((sealed.vaultDestinations?.length || 0) > 1) fail('schedule_one_storage_only');
    if (!keepCapsuleOf(sealed, capsuleStorage)) fail('schedule_storage_not_renewable');
  }
  const strip = side => (side ? (({ ref, ...rest }) => rest)(side) : null);
  return { ...job, source: strip(sealed.source), target: strip(sealed.target), signInSession: session, secretValues: sealed.secretValues === true,
    ...(enable.length ? { enableExtensions: enable } : {}),
    // Storage capsules: the route, and the storage sign-in finished in the preflight (kept only in this run's memory).
    route, ...(capsuleStorage ? { capsuleStorage, ...(capsuleExtraStorages.length ? { capsuleExtraStorages } : {}), capsulePassword: sealed.capsulePassword } : {}),
    ...(sealed.restoreCapsule ? { restoreCapsule: sealed.restoreCapsule } : {}),
    ...(sealed.restoreDrill === true ? { restoreDrill: true } : {}),
    // What a schedule bundle keeps of the customer's choices (only written with their sealed keepSignIn consent).
    // A scheduled capsule (strategy D) also keeps its storage destination (renewable credential) and the capsule password, sealed in the bundle.
    keep: { keepSignIn: sealed.keepSignIn === true, onlyChanged: sealed.onlyChanged === true, selection: sealed.rawSelection ?? null,
      capsule: SCHEDULED_CAPSULE_ROUTES.includes(route) && capsuleStorage ? keepCapsuleOf(sealed, capsuleStorage) : null },
    options: { ...job.options, ...excluded, ...(dumpMode ? { dumpMode } : {}),
      ...(Number.isFinite(Number(sealed.dumpTimeoutMin)) ? { dumpTimeoutMin: Math.min(30, Math.max(2, Math.round(Number(sealed.dumpTimeoutMin)))) } : {}),
      cleanTarget: update, confirmTarget: update && sealed.target ? sealed.target.ref : null, onlyChanged: update && sealed.onlyChanged === true,
      markTarget: sealed.source?.ref ? copyMarker(sealed.source.ref) : null } };
}

/**
 * Scheduled run: the sign-ins come from the sealed bundle (refreshed here), the customer's choices too. It is always
 * an update ("allow overwrite" was the customer's choice when they turned the schedule on), and the destination label
 * check still applies: only a destination labelled as a PortaBase copy of this same source (or an empty one).
 * If the copy cannot go ahead after the tokens were refreshed, the new tokens are saved first (`saveBundle`), because
 * Supabase may already have retired the old ones.
 */
export async function applyScheduledCopy(job, content, { listSource, checkTarget, resolveSignIn, saveBundle, storage = null, reopenHost = null }) {
  if (!resolveSignIn) fail('signin_unavailable');
  const saved = content.signIn.target?.selfHost || null;
  if (saved && !reopenHost) fail('selfhost_unavailable');
  let resolved;
  try { resolved = await resolveSignIn({ sides: saved ? { source: content.signIn.source, target: null } : content.signIn, refs: saved ? { source: job.expectRefs.source, target: null } : job.expectRefs, client: job.oauth, targetClient: job.oauthTarget }); } catch (error) {
    // A sign-in was renewed, then the setup failed: save the new refresh tokens (old ones for any side not renewed). Never masks the error.
    const rescue = rescueSession(content.signIn, error);
    if (rescue) await Promise.resolve().then(() => saveBundle(rescue)).catch(() => {});
    throw error;
  }
  const host = saved ? reopenHost({ ref: job.expectRefs.target, saved }) : null;
  const session = host ? withSelfHost(resolved.session, host) : resolved.session;
  try {
    if (host) await host.reach(resolved.source.dbUrl);
    const sealed = {
      source: supabaseEndpoint({ dbUrl: resolved.source.dbUrl, supabaseUrl: resolved.source.supabaseUrl, serviceRoleKey: resolved.source.serviceRoleKey }, 'source'),
      target: host ? host.endpoint : resolved.target ? supabaseEndpoint({ dbUrl: resolved.target.dbUrl, supabaseUrl: resolved.target.supabaseUrl, serviceRoleKey: resolved.target.serviceRoleKey }, 'target') : null,
      allowOverwrite: true, onlyChanged: content.onlyChanged, selection: content.selection, rawSelection: content.rawSelection, keepSignIn: true,
      // A v2 bundle is strategy D (capsule, then the destination from the capsule); a v1 bundle has no capsule fields and stays a direct copy.
      ...(content.capsule ? { route: content.capsule.route, vaultDestinations: [content.capsule.vault], capsulePassword: content.capsule.password } : {}),
    };
    if (content.capsule && !storage) fail('capsule_unavailable');
    return await applyEndpoints(job, sealed, { listSource, checkTarget, session, storage });
  } catch (error) {
    await saveBundle(session).catch(() => {});
    await session.close();
    throw error;
  }
}

/**
 * Seal the sign-ins the session holds now, with the customer's choices, into this job's new bundle object.
 * Returns true when saved. Never throws, never logs content.
 */
export async function saveScheduleBundle({ job, session, runnerKey, keep, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore = null, log }) {
  try {
    const signIn = session?.refreshTokens?.();
    if (!signIn || !isRunnerKey(runnerKey)) fail('schedule_signin_missing');
    const { schedule } = job;
    // Only a direct copy (version 1) or strategy D (version 2, with the capsule part) can be scheduled. Any other route, or a D run whose
    // storage has no renewable credential, saves nothing: no schedule is better than one that would run as something else.
    // (A bundle that already carries the capsule keeps it even when saved from a run that stopped before the route was set.)
    const route = keep.capsule ? keep.capsule.route : (job.route || 'direct');
    if (route !== 'direct' && !SCHEDULED_CAPSULE_ROUTES.includes(route)) fail('schedule_route_unsupported');
    if (route !== 'direct' && !keep.capsule) fail('schedule_capsule_unavailable');
    const version = route === 'direct' ? 1 : 2;
    const aad = bundleAad({ scheduleId: schedule.scheduleId, refs: job.expectRefs }, version);
    const payload = { v: version, scheduleId: schedule.scheduleId, refs: job.expectRefs, signIn, runnerKey,
      onlyChanged: keep.onlyChanged === true, selection: keep.selection ?? null, ...(version === 2 ? { capsule: keep.capsule } : {}) };
    if (bundleStore) {
      const text = await sealBundle(payload, { kmsKey: schedule.kmsKey, aad },
        { generateKey: a => bundleStore.generateKey(schedule.kmsKey, a) });
      await bundleStore.writeObject(text, { bucket: schedule.bucket, object: schedule.writeObject });
    } else {
      const token = await exchangeToken(await getDefaultToken(), provider);
      const text = await sealBundle(payload, { kmsKey: schedule.kmsKey, aad },
        { wrapKey: kmsBundleWrapper({ kmsKey: schedule.kmsKey, token, fetchImpl }) });
      await writeBundleObject(text, { bucket: schedule.bucket, object: schedule.writeObject }, { token, fetchImpl });
    }
    log(logLine({ event: 'schedule_saved', jobId: job.jobId }));
    return true;
  } catch (error) {
    log(logLine({ event: 'schedule_save_failed', jobId: job.jobId, code: safeCode(error) }));
    return false;
  }
}

/** The capsule part a schedule bundle keeps, from what this run was given and what its storage sign-in returned. Null = nothing renewable. */
function keepCapsuleOf(sealed, capsuleStorage) {
  const vault = renewableVault(sealed.vaultDestinations?.[0], capsuleStorage);
  return vault && typeof sealed.capsulePassword === 'string' ? { route: sealed.route, vault, password: sealed.capsulePassword } : null;
}

/** Read and open this scheduled run's bundle (inside the copier only). */
export async function loadScheduleBundle({ job, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore = null }) {
  const { schedule } = job;
  let text, unwrapKey;
  if (bundleStore) {
    text = await bundleStore.readObject({ bucket: schedule.bucket, object: schedule.readObject });
    unwrapKey = (wrappedKey, a) => bundleStore.unwrapKey(schedule.kmsKey, wrappedKey, a);
  } else {
    const token = await exchangeToken(await getDefaultToken(), provider);
    text = await readBundleObject({ bucket: schedule.bucket, object: schedule.readObject }, { token, fetchImpl });
    unwrapKey = kmsBundleUnwrapper({ kmsKey: schedule.kmsKey, token, fetchImpl });
  }
  const version = peekBundleVersion(text); // an unknown version stops here, with its own code, before anything is opened
  const aad = bundleAad({ scheduleId: schedule.scheduleId, refs: job.expectRefs }, version);
  const content = await openBundle(text, { kmsKey: schedule.kmsKey, aad, version }, { unwrapKey });
  return parseBundleContent(content, { scheduleId: schedule.scheduleId, refs: job.expectRefs });
}

/** Options for runFanoutCopy: streaming + zstd; secrets go in here and nowhere else. */
export function copyOptions(job, stageDir = DEFAULT_STAGE_DIR) {
  return {
    stageDir, streaming: true, checkListing: true, dumpCompress: 'zstd', copiers: job.options.copiers,
    excludeTables: job.options.excludeTables, excludeBuckets: job.options.excludeBuckets, excludeObjects: job.options.excludeObjects,
    // The customer's sealed choices for pg_dump: rows left out for these tables (--exclude-table-data), and schema only.
    // Until 2026-11-23 both were checked and then dropped here, so a full copy ran whatever was chosen.
    ...(job.options.excludeTableData?.length ? { excludeTableData: job.options.excludeTableData } : {}),
    ...(job.options.dumpMode && job.options.dumpMode !== 'full' ? { dumpMode: job.options.dumpMode } : {}),
    ...(job.options.dumpTimeoutMin ? { dumpTimeoutMin: job.options.dumpTimeoutMin } : {}),
    ...(job.options.maxDumpBytes ? { maxDumpBytes: job.options.maxDumpBytes } : {}),
    ...(job.options.cleanTarget ? { cleanTarget: true, confirmTarget: job.options.confirmTarget, onlyChanged: job.options.onlyChanged === true } : {}),
    ...(job.options.markTarget ? { markTarget: job.options.markTarget } : {}),
    source: { dbUrl: job.source.dbUrl, storageUrl: job.source.supabaseUrl, storageKey: job.source.serviceRoleKey },
    target: job.target ? { dbUrl: job.target.dbUrl, storageUrl: job.target.supabaseUrl, storageKey: job.target.serviceRoleKey } : {},
  };
}

/** Seal and store this run's record. Returns whether it was saved; never throws and never logs its content. */
export async function saveManifest({ job, run, runnerKey = null, provider, getDefaultToken, exchangeToken, fetchImpl, log }) {
  try {
    const target = job.options.manifest;
    const token = await exchangeToken(await getDefaultToken(), provider);
    const manifestObj = buildRunManifest({ jobId: job.jobId, run });
    // True zero-knowledge: when a customer runnerKey is present, seal to it so Portabase's control plane cannot decrypt names.
    const sealed = isRunnerKey(runnerKey)
      ? sealRunManifestWithRunnerKey(manifestObj, target, { runnerKey })
      : await sealRunManifest(manifestObj, target, { wrapKey: kmsWrapper({ kmsKey: target.kmsKey, token, fetchImpl }) });
    await uploadSealedManifest(sealed, target, { token, fetchImpl });
    log(logLine({ event: 'manifest_saved', jobId: job.jobId }));
    return true;
  } catch (error) {
    log(logLine({ event: 'manifest_failed', jobId: job.jobId, code: safeCode(error), status: Number.isInteger(error?.status) ? error.status : undefined }));
    return false;
  }
}

/** The control plane's renewal endpoint: same origin as the callback, so the job secret's shape does not change. */
/**
 * Sign-in copies: the copier renews its own temporary logins with the sign-ins it holds (no control plane).
 * Never throws and never logs a credential.
 */
export async function renewOwnLogins({ job, copy, log }) {
  try {
    const next = await job.signInSession.renew();
    if (!next) { log(logLine({ event: 'login_renew_failed', jobId: job.jobId, code: 'signin_renew_failed' })); return false; }
    for (const [dbUrl, password] of [[copy.source.dbUrl, next.source], ...(copy.target?.dbUrl ? [[copy.target.dbUrl, next.target]] : [])]) {
      const url = new URL(dbUrl);
      url.password = encodeURIComponent(password);
      setCurrentDatabaseUrl(dbUrl, url.href);
    }
    log(logLine({ event: 'login_renewed', jobId: job.jobId }));
    return true;
  } catch {
    log(logLine({ event: 'login_renew_failed', jobId: job.jobId, code: 'signin_renew_failed' }));
    return false;
  }
}

export function renewLoginUrl(callbackUrl) {
  return `${new URL(callbackUrl).origin}/api/cloud/copy/renew-login`;
}

/**
 * Ask the control plane for fresh temporary logins. Open connections keep working; only new
 * ones need the new password, and every psql/pg_dump picks it up through currentDatabaseUrl.
 * Never throws and never logs a credential: if renewal fails, the copy itself reports the real failure.
 */
export async function renewLogins({ job, copy, fetchImpl, log }) {
  try {
    const response = await fetchImpl(renewLoginUrl(job.callbackUrl), {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30_000),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${job.jobToken}` },
      body: JSON.stringify({ jobId: job.jobId }),
    });
    if (!response.ok) { log(logLine({ event: 'login_renew_failed', jobId: job.jobId, status: response.status })); return false; }
    const body = await response.json();
    const passwords = [[copy.source.dbUrl, body?.source?.password], [copy.target.dbUrl, body?.target?.password]];
    if (passwords.some(([, password]) => typeof password !== 'string' || !password)) {
      log(logLine({ event: 'login_renew_failed', jobId: job.jobId, code: 'invalid_renewal' }));
      return false;
    }
    for (const [dbUrl, password] of passwords) {
      const next = new URL(dbUrl);
      next.password = encodeURIComponent(password);
      setCurrentDatabaseUrl(dbUrl, next.href);
    }
    log(logLine({ event: 'login_renewed', jobId: job.jobId }));
    return true;
  } catch {
    log(logLine({ event: 'login_renew_failed', jobId: job.jobId, code: 'renew_unreachable' }));
    return false;
  }
}

const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : null);

/**
 * The only copy result that leaves the VM: verification, error code, phase,
 * counts and timings. Never table names (rows.mismatches is dropped), URLs,
 * keys or row data.
 */
export function publicJobResult(run) {
  const d = run?.details || {};
  const db = d.database || {};
  const rows = db.rows || {};
  const timings = {};
  for (const [phase, ms] of Object.entries(run?.timings || {})) if (PHASE_RE.test(phase) && count(ms) !== null) timings[phase] = ms;
  return {
    verification: run?.result?.verification === 'match' ? 'match' : 'fail',
    error: typeof d.error === 'string' && CODE_RE.test(d.error) ? d.error : null,
    // Storage's own failure code, even when a DB error is the thrown one (so a key hint is never lost).
    storageError: typeof d.storageError === 'string' && CODE_RE.test(d.storageError) ? d.storageError : null,
    phase: typeof d.phase === 'string' && PHASE_RE.test(d.phase) ? d.phase : null,
    relations: { expected: count(db.expected), missing: count(db.missing), unexpected: count(db.unexpected) },
    rows: { tables: count(rows.tables), source: count(rows.sourceTotal), target: count(rows.destTotal), mismatched: count(rows.mismatched) },
    routineFixup: { routinesRestored: count(d.routineFixup?.routines_cr_restored), aclRevokes: count(d.routineFixup?.acl_revokes) },
    // Triggers, policies, cron jobs and migration history carried from Supabase-owned schemas (platform-extras.mjs): counts only.
    // `missing` is what db_verify found absent on the destination; `skipped` what the restore could not create. Null when the source had none read.
    extras: d.extras ? { triggers: count(d.extras.triggers), policies: count(d.extras.policies), cronJobs: count(d.extras.cronJobs), migrations: count(d.extras.migrations),
      missing: count(db.extras?.missing),
      skipped: d.extras.skipped ? { trigger: count(d.extras.skipped.trigger), policy: count(d.extras.skipped.policy), cron: count(d.extras.skipped.cron), migration: count(d.extras.skipped.migration) } : null } : null,
    storage: { objects: count(d.storage?.objects), ...(count(d.storage?.uploaded) !== null ? { total: count(d.storage.total), uploaded: count(d.storage.uploaded) } : {}), slotsMismatched: count(d.finalSlotsMismatched), extras: count(d.storageExtras) },
    bytes: { dumpRaw: count(d.dumpStream?.rawBytes), dumpCompressed: count(d.dumpStream?.compressedBytes), storage: count(d.storageBytes) },
    timings,
    failure: publicFailure(d.failure),
  };
}

const SQLSTATE_RE = /^[0-9A-Z]{5}$/;
const KIND_RE = /^[A-Z][A-Z ]{0,31}$/;
/**
 * Which database statement failed, as codes only: phase (clean/restore), SQLSTATE, statement kind from a fixed
 * keyword vocabulary (e.g. 'DROP SCHEMA'), script line number and psql's exit status. Never message text or names.
 */
/**
 * Edge Functions + secret placeholders (docs/FULL-PROJECT-COPY-PLAN.md), after the database and files matched.
 * Uses the copier's own tokens (PAT or sign-in) for exactly the two locked projects. Counts only; the secret names
 * (the customer's checklist) stay in `names` and never leave the copier in clear.
 */
export async function defaultCopyEdge({ tokens, refs, stageDir, cli = 'supabase', secretValues = false, onProgress = null, preload = null }) {
  const source = { token: tokens.source, ref: refs.source }, target = { token: tokens.target, ref: refs.target };
  const functions = await copyFunctions({ source, target, cli, workDir: joinPath(stageDir, `fn-${randomUUID()}`), onProgress, preload });
  const secrets = await copySecretNames({ source, target });
  // Opt-in only: the real values, through a temporary helper that is always removed (cloud/runner/secret-values.mjs).
  let values = null;
  if (secretValues) {
    try { values = await copySecretValues({ source, target, created: secrets.created, cli, workDir: joinPath(stageDir, `sv-${randomUUID()}`) }); }
    catch (error) { throw Object.assign(error, { secretValues: publicSecretValues(error?.counts) }); }
  }
  return { functions, secrets: secrets.counts, names: secrets.names, secretValues: values };
}

/** Edge Functions onto the customer's own server. Secrets are not set there: their names are listed for the customer, and never counted as copied. */
async function selfHostedEdge({ selfHosted, job, fetchImpl, env, onProgress, preload = null, note }) {
  const source = { token: await job.signInSession.signIns.source.token(), ref: job.expectRefs.source };
  const functions = await selfHosted.copyFunctions({ source, fetchImpl, cli: env.PB_SUPABASE_CLI || 'supabase', onProgress, preload,
    workDir: joinPath(env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, `fn-${randomUUID()}`) });
  const secrets = await listSecrets({ token: source.token, ref: source.ref, fetchImpl });
  if (secrets.length) note(`add these Edge Function secrets yourself in /opt/supabase-project/.env.functions: ${secrets.map(s => s.name).join(', ').slice(0, 3000)}`);
  return { functions, secrets: { source: secrets.length, created: 0, kept: 0, reserved: 0, present: 0 }, complete: functions.matched === functions.source };
}

/**
 * Project settings (cloud/runner/project-settings.mjs), after the database, files and functions matched. The copier's own tokens, the
 * two locked projects. Counts and fixed words only; a refusal on one setting is reported for that setting and never fails the copy.
 */
export async function defaultCopySettings({ tokens, refs, fetchImpl }) {
  return copyProjectSettings({ source: { token: tokens.source, ref: refs.source }, target: { token: tokens.target, ref: refs.target }, fetchImpl });
}

/** The access check with the copier's own tokens, for exactly the two locked projects. */
export async function defaultInspect({ tokens, refs }) {
  return inspectProjects({ source: { token: tokens.source, ref: refs.source }, target: { token: tokens.target, ref: refs.target } });
}

const FN_KEYS = ['source', 'deployed', 'matched', 'settingsMatched', 'extraOnTarget'];
const SECRET_KEYS = ['source', 'created', 'kept', 'reserved', 'present'];
/** Counts only, each a safe integer or null. */
export function publicEdgeCounts(edge) {
  if (!edge) return { functions: null, secrets: null, secretValues: null };
  const pick = (o, keys) => Object.fromEntries(keys.map(k => [k, count(o?.[k])]));
  return { functions: pick(edge.functions, FN_KEYS), secrets: pick(edge.secrets, SECRET_KEYS), secretValues: publicSecretValues(edge.secretValues) };
}

export function publicFailure(f) {
  if (!f || typeof f !== 'object') return null;
  const phase = typeof f.phase === 'string' && PHASE_RE.test(f.phase) ? f.phase : null;
  if (!phase) return null;
  return {
    phase,
    sqlstate: typeof f.sqlstate === 'string' && SQLSTATE_RE.test(f.sqlstate) ? f.sqlstate : null,
    kind: typeof f.kind === 'string' && KIND_RE.test(f.kind) ? f.kind : null,
    line: count(f.line),
    exitCode: Number.isInteger(f.exitCode) && f.exitCode >= 0 && f.exitCode <= 255 ? f.exitCode : null,
  };
}

/** Give an error without a safe code (e.g. ENOENT on the teeserver socket) the stage's code. */
const stage = async (code, run) => {
  try { return await run(); } catch (error) {
    if (safeCode(error) !== 'job_failed') throw error;
    throw Object.assign(new Error(code), { code });
  }
};

/** One JSON line per event; callers pass only ids, codes, phases, hashes and numbers. */
export const logLine = fields => `pb-job ${JSON.stringify(fields)}`;

/** POST one event with the job token. Never reads or logs the response body. */
export async function postEvent({ callbackUrl, jobToken, fetchImpl, attempts = 1, headers = {}, sleep = ms => new Promise(r => setTimeout(r, ms)) }, body) {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const response = await fetchImpl(callbackUrl, {
        method: 'POST', redirect: 'error',
        headers: { 'Content-Type': 'application/json', ...headers, Authorization: `Bearer ${jobToken}`, 'Idempotency-Key': body.eventId },
        body: JSON.stringify(body),
      });
      await response.body?.cancel?.().catch?.(() => {});
      if (response.ok) return { ok: true, status: response.status, attempt };
      if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) return { ok: false, status: response.status, attempt };
    } catch { /* network error: retry */ }
    if (attempt < attempts) await sleep(Math.min(1000 * 2 ** (attempt - 1), 30_000));
  }
  return { ok: false, status: null, attempt: attempts };
}

/** Drop the copier's own temporary logins and forget the sign-ins (sign-in copies only). Never throws. */
async function closeSignIns(job) {
  const session = job?.signInSession;
  if (!session) return;
  job.signInSession = null;
  try { await session.close(); } catch { /* the login roles' TTL is the backstop */ }
}

/**
 * Run one job. Dependencies are injected (tests use fakes; main.mjs passes the
 * real token file, teeserver, metadata server, fetch and copier). Returns the process exit code.
 *   getDefaultToken()                  -> launcher-refreshed token, aud https://sts.googleapis.com
 *   getAttestationToken(aud, nonces)   -> custom-audience token from teeserver.sock (smoke proof)
 *   getIdToken(aud)                    -> VM SA ID token (Cloud Run IAM in front of /result)
 */
export async function runEnclaveJob({ env, getDefaultToken, getAttestationToken, getIdToken, exchangeToken, accessSecret, runCopy, fetchImpl, log = console.log, sleep, renewEveryMs = LOGIN_RENEW_INTERVAL_MS,
  receiveSealed = null, listSource = null, checkTarget = null, resolveSignIn = null, postReply = null, postRunLog = null,
  listInventory = null, postInventory = null, awaitPick = null, pickWaitMs = PICK_WAIT_MS, clock = Date.now,
  requirePgCa = false, copyEdge = defaultCopyEdge, inspect = defaultInspect, copySettings = defaultCopySettings, readValue = null, enableWebhooks = prepareWebhooks, writeExtensions = null, capsule = null, bundleStore = null, provision = null, reopen = null }) {
  let jobId = null, job = null, copyStarted = false, renewTimer = null;
  // The capsule this run made (storage capsules): its local file is removed at the end, whatever happens.
  let made = null;
  // Object picker: how long the customer took (not billed as runner time) and whether their picks were saved.
  let pickWait = null, selectionSaved = null;
  // The customer's run log: written here, encrypted with their runner key, readable only by them (runner-key.js).
  const runLog = [];
  const note = text => { if (runLog.length < 5000) runLog.push(`${new Date().toISOString()} ${String(text).slice(0, 4000)}`); };
  let runnerKey = null, logTarget = null, scheduleSaved = null, provider = null, preflightRefused = [];
  // Where the run is (failure-report.mjs FAILURE_STAGES): sent with a failed finish so a stop is never a guess.
  let at = 'boot';
  // The early tests, one by one (early-tests.mjs): reported live to the customer's screen while they run. Sealed copies only.
  let early = null;
  // Progress events are sent in order; the finish waits for them (see the catch below).
  let chain = Promise.resolve();
  const earlyExchangedSignIns = {};
  const forgetEarlySignIns = () => { for (const k of Object.keys(earlyExchangedSignIns)) { earlyExchangedSignIns[k]?.forget?.(); delete earlyExchangedSignIns[k]; } };
  const during = (name, fn) => (fn ? async (...args) => { at = name; return fn(...args); } : fn);
  // The early sign-in test (signin-preflight.mjs): which way each side signed in, how long it took, every refused read.
  const notePreflight = p => {
    const way = v => (v === 'token' ? 'access token' : 'Supabase sign-in');
    note(`early test: source by ${way(p.via?.source)}, ${job?.expectRefs?.target === null ? 'no destination' : `destination by ${way(p.via?.target)}`}; ${p.checks} reads at once in ${p.ms} ms, ${p.refused.length ? `${p.refused.length} refused, nothing was written` : 'none refused'}`);
    for (const line of preflightLines(p)) note(line);
  };
  const keepSchedule = async keep => {
    scheduleSaved = await saveScheduleBundle({ job, session: job.signInSession, runnerKey, keep, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore, log });
    return scheduleSaved;
  };
  const sendLog = async () => {
    if (!runnerKey || job?.ping === true) return;
    // Interactive runs: the result screen reads the log from the hand-off relay (unchanged).
    if (logTarget && postRunLog) {
      try { await postRunLog({ ...logTarget, log: await encryptRunLog({ runId: logTarget.runId, lines: runLog, runnerKey }), fetchImpl }); }
      catch { log(logLine({ event: 'run_log_unsent', jobId })); }
    }
    // Every run (interactive, 1-click, scheduled): the same ciphertext also goes to the site with the job token, so the
    // customer can open any run's log later. One attempt; a site that does not know the event (400) must not slow or fail the run.
    if (job?.callbackUrl && jobId) {
      try {
        const sent = await postEvent({ callbackUrl: job.callbackUrl, jobToken: job.jobToken, fetchImpl, attempts: 1, sleep },
          { jobId, eventId: randomUUID(), event: 'log', log: await encryptRunLog({ runId: jobId, lines: runLog, runnerKey }) });
        if (!sent.ok) log(logLine({ event: 'run_log_unsent', jobId }));
      } catch { log(logLine({ event: 'run_log_unsent', jobId })); }
    }
  };
  try {
    jobId = assertJobId(env.PB_JOB_ID);
    // The copier image sets requirePgCa (main.mjs): without a usable Supabase CA file the job stops here, before the secret is
    // fetched and before any database connection, instead of falling back to an unverified TLS connection.
    if (requirePgCa) assertPostgresCaReady(env);
    const projectNumber = env.PB_PROJECT_NUMBER;
    provider = providerResource(projectNumber);
    log(logLine({ event: 'start', jobId }));
    const attestation = await stage('attestation_unavailable', () => getDefaultToken());
    const federated = await stage('sts_exchange_failed', () => exchangeToken(attestation, provider));
    const text = await stage('secret_access_failed', () => accessSecret(federated, secretVersionName(projectNumber, jobId)));
    job = parseJobSecret(text, jobId);
    log(logLine({ event: 'secret_released', jobId, mode: job.mode }));
    const post = (body, attempts = 1) => (job.callbackUrl
      ? postEvent({ callbackUrl: job.callbackUrl, jobToken: job.jobToken, fetchImpl, attempts, sleep }, { jobId, eventId: randomUUID(), ...body })
      : Promise.resolve({ ok: true, status: null }));

    if (job.mode === 'smoke') {
      const sha256 = createHash('sha256').update(text, 'utf8').digest('hex');
      const audience = callbackAudience(job.callbackUrl);
      const proof = await stage('attestation_unavailable', () => getAttestationToken(audience, smokeNonces(jobId, sha256)));
      const idToken = await stage('id_token_unavailable', () => getIdToken(audience));
      log(`smoke ok sha256=${sha256}`);
      const sent = await postEvent({ callbackUrl: job.callbackUrl, jobToken: job.jobToken, fetchImpl, attempts: FINISH_ATTEMPTS, sleep,
        headers: { 'X-Serverless-Authorization': `Bearer ${idToken}` } },
        { jobId, eventId: randomUUID(), event: 'smoke', sha256, attestationToken: proof });
      if (!sent.ok) { log(logLine({ event: 'callback_failed', jobId, status: sent.status })); return 1; }
      return 0;
    }

    // This image has no incremental runner (feat/capsule-incremental), and its baseline key is not proven. Refuse
    // before touching either project, and report it (the catch below posts the finish), instead of silently copying in full.
    if (job.options.storageMode !== 'full') fail('incremental_not_available');

    early = job.mode === 'sealed-copy' ? createEarlyTracker(tests => { chain = chain.then(() => post({ event: 'progress', tests })).catch(() => {}); }) : null;
    const trackSignIn = fn => (!early || !fn ? fn : async (...args) => {
      try { const out = await fn(...args); early.signIn(out?.session?.preflight); return out; }
      catch (error) { early.signIn(error?.preflight, error); throw error; }
    });
    const onPhase = phase => {
      if (!PHASE_RE.test(phase)) return;
      log(logLine({ event: 'phase', jobId, phase }));
      note(`phase ${phase}`);
      chain = chain.then(() => post({ event: 'progress', phase })).catch(() => {});
    };
    const sealedMode = job.mode === 'sealed-copy' || job.mode === 'scheduled-copy';
    if (job.mode === 'scheduled-copy') {
      // No browser: the customer's sign-ins and choices come from their sealed bundle, opened only here.
      at = 'schedule_bundle';
      const content = await stage('schedule_bundle_unreadable', () => loadScheduleBundle({ job, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore }));
      runnerKey = content.runnerKey;
      log(logLine({ event: 'schedule_opened', jobId }));
      const keep = { onlyChanged: content.onlyChanged, selection: content.rawSelection, capsule: content.capsule };
      const before = job;
      at = 'signin';
      if (job.ping === true) {
        if (content.signIn.target?.selfHost) fail('ping_not_for_selfhost');
        // Daily ping: the sign-ins are renewed, both databases are asked a few fixed read-only questions, the new bundle is saved, and that is all.
        // It returns here: nothing below (copy, preflight, destination check, capsule, storage) is ever reached by a ping.
        const outcome = await runPing({ job, content, resolveSignIn: during('signin', resolveSignIn), readValue: during('ping', readValue),
          endpointFor: (resolved, side) => supabaseEndpoint({ dbUrl: resolved.dbUrl, supabaseUrl: resolved.supabaseUrl, serviceRoleKey: resolved.serviceRoleKey }, side),
          saveBundle: async session => { scheduleSaved = await saveScheduleBundle({ job, session, runnerKey, keep, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore, log }); return scheduleSaved; } });
        scheduleSaved = outcome.scheduleSaved;
        log(logLine({ event: 'ping', jobId, source: outcome.ping.source, target: outcome.ping.target }));
        const finish = { verification: outcome.error ? 'fail' : 'match', phase: 'start', ping: outcome.ping, scheduleSaved: outcome.scheduleSaved, ...(outcome.error ? { error: outcome.error } : {}) };
        const sent = await post({ event: 'finish', result: finish }, FINISH_ATTEMPTS);
        if (!sent.ok) log(logLine({ event: 'callback_failed', jobId, status: sent.status }));
        return outcome.error ? 1 : 0;
      }
      // Scheduled capsule: the storage credential is renewed HERE (Dropbox or Google Drive refresh token; S3 and R2 keys as given). A storage
      // account that REALLY refuses it is the customer's to fix: schedule_storage_expired, the schedule pauses, they set up a new agent. One that
      // could not be reached is schedule_storage_unreachable: an ordinary failed run (capsule-job.mjs scheduledStorageError).
      const renewStorage = capsule ? async vault => {
        try { return await connectStorage({ vault, clients: job.storageClients, exchange: capsule.exchange, refresh: capsule.refresh, quota: capsule.quota, managedVault: capsule.managedVault || null, fetchImpl }); }
        catch (error) { throw scheduledStorageError(error); }
      } : null;
      job = await applyScheduledCopy(job, content, { listSource: during('source_list', listSource), checkTarget: during('destination_check', checkTarget), resolveSignIn, storage: renewStorage,
        reopenHost: reopen && readValue ? ({ ref, saved }) => {
          const host = reopen({ ref, saved, stageDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, runner: runnerIdentity(env), fetchImpl, note });
          return { ...host, reach: during('selfhost', async sourceDbUrl => {
            const db = String(await readValue(sourceDbUrl, SOURCE_SIZE_SQL) ?? '').trim();
            await host.connect({ dbBytes: /^[0-9]{1,18}$/.test(db) ? Number(db) : fail('selfhost_size_unknown') });
          }) };
        } : null,
        saveBundle: async session => { scheduleSaved = await saveScheduleBundle({ job: before, session, runnerKey, keep, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore, log }); } });
      if (job.signInSession?.preflight) notePreflight(job.signInSession.preflight);
      note(`scheduled run, projects checked: ${job.expectRefs.source} -> ${job.expectRefs.target}`);
    } else if (sealedMode) {
      // The customer's browser seals the keys to this copier's attested key; the relay only carries ciphertext.
      if (!receiveSealed || !listSource) fail('sealed_copy_unavailable');
      at = 'handoff';
      // The project ids each side's sign-in listed: a sealed lookup may only read these (lookups.mjs), never another project.
      const knownRefsBySide = {};
      const onEarlySignIn = async (side, payload) => {
        const replyKey = typeof payload?.replyKey === 'string' && /^[A-Za-z0-9_-]{87}$/.test(payload.replyKey) ? payload.replyKey : null;
        const signInInput = replyKey ? { code: payload.code, codeVerifier: payload.codeVerifier } : payload;
        const parsedSide = parseSignInSide(signInInput, side);
        const client = side === 'target' ? (job.oauthTarget || job.oauth) : job.oauth;
        const live = await finishSignIn(parsedSide, client, { fetchImpl });
        if (earlyExchangedSignIns[side]) earlyExchangedSignIns[side].forget();
        earlyExchangedSignIns[side] = live;
        note(`${side} sign-in exchanged immediately inside enclave`);
        let projectsBox = null;
        if (replyKey) {
          try {
            const token = await live.token();
            const res = await fetchImpl('https://api.supabase.com/v1/projects', {
              headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
              signal: AbortSignal.timeout(10_000),
            });
            if (res.ok) {
              const raw = await res.json().catch(() => []);
              const projects = Array.isArray(raw)
                ? raw.filter(p => p && typeof p.id === 'string' && /^[a-z0-9]{20}$/.test(p.id))
                  .map(p => ({ id: p.id, name: String(p.name || p.id).slice(0, 120), region: String(p.region || '').slice(0, 40), status: String(p.status || '').slice(0, 40) }))
                : [];
              knownRefsBySide[side] = new Set(projects.map(p => p.id).filter(id => /^[a-z]{20}$/.test(id)));
              projectsBox = await sealToEnclave({ projects }, replyKey, { runId: job.handoff.runId });
              note(`${side} project list (${projects.length}) sealed to browser`);
            }
          } catch { /* project listing is optional; never fails the sign-in */ }
        }
        return projectsBox ? { projectsBox } : {};
      };
      // One sealed lookup (sizes, features, inventory, bucket files) for a side already signed in. The runner seals the answer to the request's own reply key.
      const onLookup = async payload => {
        const request = parseLookup(payload);
        const live = earlyExchangedSignIns[request.side];
        const refuse = error => ({ replyKey: request.replyKey, result: { kind: request.kind, ok: false, error } });
        if (!live) return refuse('not_signed_in');
        let token = '';
        try { token = await live.token(); } catch { return refuse('token_rejected'); }
        return { replyKey: request.replyKey, result: await answerLookup(request, { token, knownRefs: knownRefsBySide[request.side], fetchImpl }) };
      };
      const { secrets, open } = await stage('handoff_failed', () => receiveSealed({ relayUrl: job.handoff.relayUrl, runId: job.handoff.runId,
        agentToken: `copyjob:${jobId}:${job.jobToken}`, job: sealedAttestedJob(jobId, job.expectRefs), onEarlySignIn, onLookup }));
      at = 'package';
      early?.begin();
      log(logLine({ event: 'keys_received', jobId }));
      note('your sealed package arrived and was opened inside this runner');
      // The runner key: the one the customer brought back, or a new one made here. A new key is sealed to the
      // customer's browser (reply key) and never leaves this machine in clear.
      const { runnerKey: givenKey, replyKey, ...copySecrets } = secrets;
      if (givenKey !== undefined && !isRunnerKey(givenKey)) fail('invalid_runner_key');
      if (replyKey !== undefined && !(typeof replyKey === 'string' && /^[A-Za-z0-9_-]{87}$/.test(replyKey))) fail('invalid_reply_key');
      runnerKey = givenKey || generateRunnerKey();
      logTarget = { relayUrl: job.handoff.relayUrl, runId: job.handoff.runId, agentToken: `copyjob:${jobId}:${job.jobToken}` };
      const keyId = await runnerKeyId(runnerKey);
      note(`runner key ${keyId} (${givenKey ? 'the key you brought' : 'new, made inside this runner'})`);
      if (replyKey && postReply) {
        await postReply({ ...logTarget, replyKey, payload: givenKey ? { keyId, generated: false } : { runnerKey, keyId, generated: true }, fetchImpl })
          .then(() => note('key sent to your browser, sealed'))
          .catch(() => note('could not send the key to your browser'));
      }
      // Object picker (docs/OBJECT-PICKER-PLAN.md): read the source's list here, seal it to the customer's browser tab,
      // wait for their picks sealed back to this copier, keep them sealed in Google Cloud. Nothing is written before.
      // The destination, read-only, before the customer confirms: first two table and file names (a reminder of which project this is),
      // disk size, auto-growth, and whether the source database fits. A read that fails is reported as "could not be read", never guessed.
      // Supabase Vector, read-only: pgvector and vector data in the source, pgvector in the destination.
      const checkVector = async ({ sourceDbUrl, targetDbUrl }) => {
        const [src, dst] = await Promise.all([readValue(sourceDbUrl, VECTOR_SOURCE_SQL), readValue(targetDbUrl, VECTOR_TARGET_SQL)]);
        const parsed = JSON.parse(String(src).trim());
        const t = String(dst).trim();
        if (typeof parsed?.ext !== 'boolean' || typeof parsed?.data !== 'boolean' || !['true', 'false'].includes(t)) fail('vector_check_failed');
        note(`Supabase Vector: source pgvector ${parsed.ext ? 'on' : 'off'}, vector data ${parsed.data ? 'yes' : 'no'}; destination pgvector ${t === 'true' ? 'on' : 'off'}`);
        return { sourceExt: parsed.ext, sourceData: parsed.data, targetExt: t === 'true' };
      };
      // Extension Match, read-only: the source's extensions and whether anything uses each; the destination's turned-on and offered ones.
      const checkExtensions = async ({ sourceDbUrl, targetDbUrl }) => {
        const [src, dst] = await Promise.all([readValue(sourceDbUrl, EXTENSIONS_SOURCE_SQL), readValue(targetDbUrl, EXTENSIONS_TARGET_SQL)]);
        const reads = parseExtensionReads(src, dst);
        note(`extensions: source ${reads.source.map(e => `${e.name}${e.used ? '*' : ''}`).join(', ')} (* in use); destination on: ${reads.target.installed.join(', ')}`);
        return reads;
      };
      const peekDestination = async ({ counts, sourceDbUrl, targetDbUrl, targetToken, targetRef, sourceRef = null }) => {
        const json = text => { try { return JSON.parse(text); } catch { return null; } };
        const [peeked, sizeText, storageText, cap] = await Promise.all([
          readValue(targetDbUrl, TARGET_PEEK_SQL).then(json, () => null),
          readValue(sourceDbUrl, SOURCE_SIZE_SQL).catch(() => null),
          readValue(sourceDbUrl, SOURCE_STORAGE_BYTES_SQL).catch(() => '0'),
          fetchDestinationCapacity({ token: targetToken, projectRef: targetRef, fetchImpl }).catch(() => null),
        ]);
        const sourceBytes = /^[0-9]{1,18}$/.test(String(sizeText ?? '').trim()) ? Number(String(sizeText).trim()) : null;
        const sourceStorageBytes = /^[0-9]{1,18}$/.test(String(storageText ?? '').trim()) ? Number(String(storageText).trim()) : 0;
        // Clearing and loading happen in one transaction (so a failed load leaves the destination as it was): the old data's space is
        // only freed at the end, and the room is therefore judged against the free disk as it is now.
        const blocks = cap && sourceBytes !== null ? destinationBlocks(cap, { dbBytes: sourceBytes, storageBytes: sourceStorageBytes }) : null;
        const report = destinationReport({ counts, peek: peeked, cap, sourceBytes, blocks, sourceRef });
        note(`destination read before asking you: ${report.earlierCopy ? 'an earlier PortaBase copy of this source (incremental update)' : report.overrideNeeded ? 'it holds something' : 'empty'}, disk ${report.disk.sizeGb ?? '?'} GB (${report.disk.freeGb ?? '?'} GB free), `
          + `auto-growth ${report.disk.autoGrow === null ? 'unknown' : report.disk.autoGrow ? 'on' : 'off'}, source DB ${report.disk.sourceGb ?? '?'} GB + Storage ${Math.round(sourceStorageBytes / 1e6)} MB, fits: ${report.disk.fits === null ? 'unknown' : report.disk.fits ? 'yes' : 'no'}`);
        return report;
      };
      const pick = async ({ dbUrl, sourceRef, targetRef = null, confirm = null, withInventory = true, overwriteNeeded = false, destination = null }) => {
        at = 'your_answer';
        if (!replyKey || !postInventory || !awaitPick || !open || (withInventory && !listInventory)) fail('pick_unavailable');
        onPhase('picking');
        const inventory = withInventory ? buildInventory(await stage('inventory_unreadable', () => listInventory(dbUrl)), sourceRef) : null;
        const report = confirm ? buildConfirm({ sourceRef, targetRef, functions: confirm.functions, targetFunctions: confirm.targetFunctions,
          secretNames: confirm.secretNames, inventory, overwriteNeeded, destination }) : null;
        await stage('inventory_unsent', () => postInventory({ ...logTarget, replyKey, inventory: report || inventory, fetchImpl }));
        if (inventory) note(`table list sent to your browser, sealed (${inventory.schemas.reduce((n, s) => n + s.tables.length, 0)} tables, ${inventory.buckets.length} buckets)`);
        if (report) note(`access confirmed; checklist sent to your browser, sealed (${report.functions} Edge Functions, ${report.secrets.length} secrets)`);
        const asked = clock();
        const payload = await awaitPick({ ...logTarget, open, timeoutMs: pickWaitMs, fetchImpl });
        pickWait = Math.max(0, clock() - asked);
        const picked = report ? parseAck(payload, report) : parsePickPayload(payload);
        if (report) note('your checklist arrived sealed: every item ticked');
        if (report?.overwriteNeeded) note('you confirmed, sealed, overwriting the database of the earlier copy in this destination');
        if (report?.destination?.overrideNeeded) note('you typed, sealed, the words that allow this destination to be cleared and replaced');
        note(`your choices arrived sealed (${picked.selection ? picked.selection.exclude.length : 0} left out)`);
        log(logLine({ event: 'picked', jobId, waitMs: pickWait }));
        if (picked.selection) {
          selectionSaved = await saveSelection({ job, sourceRef, selection: picked.selection, provider, getDefaultToken, exchangeToken, fetchImpl, bundleStore, log });
          note(selectionSaved ? 'your choices were saved, sealed, in the encrypted bundle store' : 'your choices could not be saved; this copy uses them anyway');
        }
        return picked;
      };
      const checkDestCapacity = async ({ sourceDbUrl, targetRef, targetToken, scrubDestination = false }) => {
        const [dbText, storageText, cap] = await Promise.all([
          sourceDbUrl ? readValue(sourceDbUrl, SOURCE_SIZE_SQL).catch(() => null) : Promise.resolve(null),
          sourceDbUrl ? readValue(sourceDbUrl, SOURCE_STORAGE_BYTES_SQL).catch(() => '0') : Promise.resolve('0'),
          targetToken && targetRef ? fetchDestinationCapacity({ token: targetToken, projectRef: targetRef, fetchImpl }).catch(() => null) : Promise.resolve(null),
        ]);
        const dbBytes = /^[0-9]{1,18}$/.test(String(dbText ?? '').trim()) ? Number(String(dbText).trim()) : null;
        const storageBytes = /^[0-9]{1,18}$/.test(String(storageText ?? '').trim()) ? Number(String(storageText).trim()) : 0;
        const verdict = evaluateDestCapacity({ cap, dbBytes, storageBytes, headroom: 1.25, scrubDestination });
        note(verdict.notice);
        return verdict;
      };
      const checkDestParams = async ({ sourceDbUrl, targetDbUrl, targetRef, targetToken, isBlank }) => {
        const [destRaw, srcCountRaw] = await Promise.all([
          readValue(targetDbUrl, DEST_PARAMS_SQL).catch(() => null),
          sourceDbUrl ? readValue(sourceDbUrl, SOURCE_OBJECT_COUNT_SQL).catch(() => '0') : Promise.resolve('0'),
        ]);
        const sourceObjectCount = Number.parseInt(String(srcCountRaw || '0').trim(), 10) || 0;
        const verdict = evaluateDestParams({ sourceObjectCount, current: destRaw });
        if (verdict.needsClusterPatch && isBlank && targetToken && targetRef) {
          const applied = await applyDestClusterParams({
            targetRef,
            managementToken: targetToken,
            clusterPatch: verdict.clusterPatch,
            fetchImpl,
            waitReady: async () => {
              const wait = sleep || (ms => new Promise(r => setTimeout(r, ms)));
              for (let attempt = 0; attempt < 10; attempt++) {
                await wait(3000);
                const ok = await readValue(targetDbUrl, 'SELECT 1::text').then(() => true, () => false);
                if (ok) return;
              }
            },
          });
          note(applied.applied ? verdict.notice : `destination Postgres cluster parameter update could not be applied automatically (${applied.reason}); continuing with session tuning`);
        } else {
          note(verdict.notice);
        }
        return verdict;
      };
      try {
        job = await applySealedCopy(job, copySecrets, { listSource: during('source_list', listSource), checkTarget: during('destination_check', checkTarget),
          resolveSignIn: trackSignIn(during('signin', resolveSignIn)), earlySignIns: earlyExchangedSignIns, pick, inspect: during('access_check', inspect), peek: readValue ? during('destination_check', peekDestination) : null, vector: readValue ? during('destination_check', checkVector) : null, extensions: readValue ? during('destination_check', checkExtensions) : null, destCapacity: readValue ? during('destination_check', checkDestCapacity) : null, destParams: readValue ? during('destination_check', checkDestParams) : null,
          // Storage capsules: the customer's storage sign-in, finished and checked here (only when this copier has the storage connectors).
          storage: capsule ? vault => connectStorage({ vault, clients: job.storageClients, exchange: capsule.exchange, quota: capsule.quota, managedVault: capsule.managedVault || null, fetchImpl }) : null,
          selfHost: provision && readValue ? during('selfhost', async ({ config, sourceDbUrl }) => {
            onPhase('selfhost');
            const [db, files] = await Promise.all([readValue(sourceDbUrl, SOURCE_SIZE_SQL), readValue(sourceDbUrl, SOURCE_STORAGE_BYTES_SQL)]);
            const bytes = [db, files].map(v => (/^[0-9]{1,18}$/.test(String(v ?? '').trim()) ? Number(String(v).trim()) : fail('selfhost_size_unknown')));
            return provision({ config, dataBytes: bytes[0] + bytes[1], stageDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, runner: runnerIdentity(env), fetchImpl, note });
          }) : null,
          onTest: early ? (id, status, extra = {}) => early.set(id, { status, ...extra }) : null });
      } catch (error) {
        // A refused early test is noted in the shared error path below (sealed and scheduled runs alike).
        if (!error?.preflight && typeof error?.step === 'string' && (error.side === 'source' || error.side === 'target')) {
          // Say which Supabase call was refused, so a sign-in that cannot be used is not a guess.
          note(`Supabase refused the ${error.side} sign-in at: ${error.step}${Number.isInteger(error.status) ? ` (HTTP ${error.status})` : ''}`);
        }
        throw error;
      }
      if (job.signInSession?.preflight) notePreflight(job.signInSession.preflight);
      note(`projects checked: ${job.expectRefs?.source || '?'} -> ${job.expectRefs?.target || '?'}`);
    }
    // Secret values need Edge Functions write on the source. Find out now, read-only, not after minutes of copying.
    // A Supabase sign-in (not a pasted token): the CLI that copies the functions must accept its access token. Checked read-only now.
    at = 'tool_check';
    if (job.signInSession && job.expectRefs) {
      early?.set('tool', { status: 'running' });
      for (const side of ['source', 'target']) {
        const signIn = job.signInSession.signIns?.[side];
        if (!signIn?.bundleSide?.()?.refreshToken) continue; // only a real Supabase sign-in carries a refresh token; a pasted token does not
        await checkCliAccess({ token: await signIn.token(), ref: job.expectRefs[side], cli: env.PB_SUPABASE_CLI || 'supabase',
          workDir: joinPath(env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, `cli-check-${randomUUID()}`) });
      }
      note('Supabase sign-in accepted by the copy tool (checked before anything was written)');
    }
    if (job.secretValues === true && job.signInSession && job.expectRefs) {
      await checkBridgeAccess({ source: { token: await job.signInSession.signIns.source.token(), ref: job.expectRefs.source } });
      note('source token may deploy Edge Functions (checked before anything was written)');
    }
    early?.finish();
    const started = await post({ event: 'progress', phase: 'start' }, START_ATTEMPTS);
    if (!started.ok) log(logLine({ event: 'start_unacked', jobId, status: started.status }));
    copyStarted = true;
    job.signInSession?.selfHost?.keep();
    const copy = copyOptions(job, env.PB_STAGE_DIR || DEFAULT_STAGE_DIR);
    // Which database mode this run uses, said in the customer's run log and in the finish report (counts only).
    const runMode = publicRunMode({ dumpMode: copy.dumpMode ?? 'full', rowsSkippedTables: copy.excludeTableData?.length ?? 0 });
    note(runModeLine(runMode));
    if (job.signInSession) {
      // Sign-in copy: the copier made the logins itself, so it renews them itself (and drops them at the end).
      renewTimer = setInterval(() => { renewOwnLogins({ job, copy, log }); }, renewEveryMs);
      renewTimer.unref?.();
    } else if (!sealedMode) {
      // The first login was made before this VM existed and may already have lapsed, so renew before any connection.
      // (Sealed copies use the customer's own password: nothing to renew.)
      await renewLogins({ job, copy, fetchImpl, log });
      renewTimer = setInterval(() => { renewLogins({ job, copy, fetchImpl, log }); }, renewEveryMs);
      renewTimer.unref?.();
    }
    let manifestData = null;
    // Live data volume for the customer's status screen: numbers only, every few seconds, one try each (best effort).
    let lastSample = null;
    const onTransfer = sample => { if (!sample?.functions) lastSample = sample; chain = chain.then(() => post({ event: 'progress', transfer: sample })).catch(() => {}); };
    // Edge Function progress rides on the last file sample (the status endpoint needs its numbers), with the step and count added.
    const onFunctions = f => onTransfer({ ...(lastSample || { bytesDone: 0, objectsDone: 0, objectsTotal: null }), functions: f });
    // Room at the destination, checked once the real database size is known and before anything is written. A read that fails
    // or an unverifiable plan never blocks (the copy then simply runs); only a clear shortfall does.
    const selfHosted = job.signInSession?.selfHost || null;
    const destinationRoom = job.signInSession && job.expectRefs && !selfHosted ? async dbBytes => {
      const [cap, storageText] = await Promise.all([
        fetchDestinationCapacity({ token: await job.signInSession.signIns.target.token(), projectRef: job.expectRefs.target, fetchImpl }).catch(() => null),
        readValue && copy.source?.dbUrl ? readValue(copy.source.dbUrl, SOURCE_STORAGE_BYTES_SQL).catch(() => '0') : Promise.resolve('0'),
      ]);
      const storageBytes = /^[0-9]{1,18}$/.test(String(storageText ?? '').trim()) ? Number(String(storageText).trim()) : 0;
      const word = v => (typeof v === 'string' && /^[A-Za-z0-9 ]{1,16}$/.test(v) ? v : 'unknown');
      const gb = v => (Number.isFinite(v) && v >= 0 ? String(Math.round(v * 10) / 10) : '?');
      note(`destination: ${word(cap?.compute)} compute, ${word(cap?.plan)} plan, disk ${gb(cap?.diskSizeGb)} GB (${gb(cap?.diskAvailBytes / 1e9)} GB free), source Storage ${Math.round(storageBytes / 1e6)} MB`);
      return destinationBlocks(cap, { dbBytes, storageBytes }).find(code => !UNVERIFIED_DESTINATION_BLOCKS.includes(code)) || null;
    } : null;
    // Auto-Enable Required Database Extensions in Destination (owner 2026-11-24): after every preflight check passed and the customer
    // answered, the first write turns on what the checks listed. A refusal stops the copy here; nothing else has been written.
    if (job.enableExtensions?.length) {
      at = 'extensions_enable';
      const list = job.enableExtensions.map(e => e.name).join(', ');
      if (!writeExtensions) fail('extensions_enable_failed');
      try { await writeExtensions(copy.target.dbUrl, enableExtensionsSql(job.enableExtensions)); }
      catch (error) {
        note(`could not turn on in the destination: ${list} (${safeCode(error)})`);
        throw Object.assign(new Error('extensions_enable_failed'), { code: 'extensions_enable_failed' });
      }
      note(`turned on in the destination before copying: ${list}`);
    }
    // Database Webhooks: a trigger that calls Supabase's webhook function cannot be created on a destination that has them off, and one
    // such trigger would roll the whole copy back. Switch them on first, only when the source uses them and the destination lacks them.
    // This runs before anything is written, so a refusal stops the copy with the destination untouched.
    if (job.signInSession && job.expectRefs && !selfHosted && readValue && routeWritesTarget(job.route || 'direct')) {
      at = 'webhooks';
      try {
        const hooks = await enableWebhooks({ sourceValue: sql => readValue(copy.source.dbUrl, sql), targetValue: sql => readValue(copy.target.dbUrl, sql),
          token: await job.signInSession.signIns.target.token(), ref: job.expectRefs.target, fetchImpl });
        if (hooks !== 'not_needed') note(`database webhooks: ${hooks}`);
      } catch (error) {
        note(`database webhooks could not be switched on: ${safeCode(error)}`);
        throw Object.assign(new Error('webhooks_enable_failed'), { code: 'webhooks_enable_failed' });
      }
    }
    // Storage capsules (owner 2026-11-24): built from the source, checked against its own manifest, uploaded, read back from the customer's
    // storage and compared, all BEFORE the destination is written. B stops here; C then copies from the source; D fills the destination
    // from the capsule itself (its dump, files and functions feed the usual engine), which the usual check then proves against the source.
    const route = job.route || 'direct';
    if (isRestoreRoute(route)) {
      at = 'capsule';
      onPhase('capsule');
      if (!job.capsuleStorage) fail('capsule_unavailable');
      const started = Date.now();
      const listed = await listCapsules({ provider: job.capsuleStorage.provider, auth: job.capsuleStorage.auth, fetchImpl });
      if (!Array.isArray(listed) || listed.length === 0) fail('capsule_not_found');
      const wantName = job.restoreCapsule && job.restoreCapsule !== 'most-recent' ? job.restoreCapsule : null;
      const chosen = wantName ? listed.find(c => c.name === wantName || c.name.endsWith(`/${wantName}`)) : listed[0];
      if (!chosen) fail('capsule_not_found');
      note(`restoring capsule ${chosen.name} from ${job.capsuleStorage.provider}`);
      made = await fetchAndOpenCapsule({
        storage: job.capsuleStorage,
        ref: chosen.ref,
        password: job.capsulePassword,
        tmpDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR,
        fetchImpl, note, onPhase,
      });
      note(`capsule downloaded and verified in ${Math.round((Date.now() - started) / 1000)} s`);
    } else if (isCapsuleRoute(route)) {
      at = 'capsule';
      onPhase('capsule');
      if (!capsule || !job.capsuleStorage) fail('capsule_unavailable');
      const started = Date.now();
      const signIns = job.signInSession?.signIns;
      const sourceToken = signIns ? await signIns.source.token() : null;
      // Live file counts during the capsule's Storage step: the same count-only samples as the direct copy (best effort).
      const storageSampler = createCapsuleStorageSampler({ emit: onTransfer });
      let sourceTableCounts = null;
      if (job.restoreDrill === true && readValue && copy.source?.dbUrl) {
        try {
          const rawCounts = await readValue(copy.source.dbUrl, TABLE_ROW_COUNTS_SQL);
          const lastLine = String(rawCounts || '').trim().split(/\r?\n/).filter(Boolean).pop() || '[]';
          const parsedCounts = JSON.parse(lastLine);
          if (Array.isArray(parsedCounts)) sourceTableCounts = parsedCounts;
        } catch { /* best effort: drill still validates Postgres 17 restore cleanly even if source count query fails */ }
      }
      const mkId = runnerKey ? await runnerKeyId(runnerKey).catch(() => null) : null;
      try { made = await makeCapsule({ storage: job.capsuleStorage, extraStorages: job.capsuleExtraStorages || [], password: job.capsulePassword,
        masterKey: runnerKey || null, masterKeyId: mkId, restoreDrill: job.restoreDrill === true, sourceTableCounts,
        stageDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, jobId, route, fetchImpl, note, onPhase,
        build: () => capsule.build({ source: { dbUrl: copy.source.dbUrl, ref: job.expectRefs.source, storageUrl: copy.source.storageUrl, storageKey: copy.source.storageKey },
          token: sourceToken, stageDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, cli: env.PB_SUPABASE_CLI || 'supabase', onPhase,
          options: { excludeTables: copy.excludeTables, excludeTableData: copy.excludeTableData, dumpMode: copy.dumpMode, excludeBuckets: copy.excludeBuckets,
            excludeObjects: copy.excludeObjects, copiers: copy.copiers, runId: jobId, onObject: storageSampler.onObject,
            restoreDrill: job.restoreDrill === true, sourceTableCounts, note } }) }); }
      catch (error) { throw job.mode === 'scheduled-copy' ? scheduledUploadError(error, job.capsuleStorage.provider) : error; }
      finally { storageSampler.stop(); }
      note(`capsule step took ${Math.round((Date.now() - started) / 1000)} s`);
      if (route === 'vault-only') {
        // B: the capsule is the whole job. A Match means: built, uploaded, read back from your storage and identical. Nothing else written.
        clearInterval(renewTimer);
        await chain;
        const result = publicJobResult({ result: { verification: 'match' }, details: { phase: 'done', storage: { objects: made.public.files },
          dumpStream: { rawBytes: made.public.databaseBytes }, storageBytes: made.public.storageBytes }, timings: { capsule: Date.now() - started } });
        Object.assign(result, { route, targetUntouched: true, capsule: publicCapsule(made.public), runMode,
          ...(made.public.billOfLading ? { billOfLading: made.public.billOfLading } : {}) }, publicEdgeCounts(null));
        result.settings = null;
        if (early) result.earlyTests = early.snapshot();
        // The daily capsule: the sign-ins are kept (or renewed) sealed, exactly as for the other schedules.
        if (job.schedule && job.signInSession && (job.mode === 'scheduled-copy' || job.keep?.keepSignIn)) {
          result.scheduleSaved = await keepSchedule(job.keep);
          if (result.scheduleSaved === true) result.scheduleCapsule = true;
        }
        await made.local.cleanup();
        note(`result ${result.verification} (capsule only; the destination was not touched)`);
        await closeSignIns(job);
        note('sign-ins closed; this runner will now be deleted');
        await sendLog();
        const sent = await post({ event: 'finish', result }, FINISH_ATTEMPTS);
        if (!sent.ok) log(logLine({ event: 'callback_failed', jobId, status: sent.status }));
        return 0;
      }
    }
    at = 'copy';
    // D & Restore: the engine reads the capsule instead of a live source.
    const fromCapsule = made && (route === 'vault-to-supabase' || isRestoreRoute(route)) ? capsuleSource(made) : null;
    let run;
    try {
      run = await runCopy(copy, { onPhase, onTransfer, onManifest: data => { manifestData = data; }, ...(destinationRoom ? { destinationRoom } : {}),
        ...(fromCapsule ? { dumpDatabase: fromCapsule.dumpDatabase, storageReader: fromCapsule.storageReader, sourceClock: fromCapsule.sourceClock } : {}) });
    } finally { if (made && !fromCapsule) await made.local.cleanup(); }
    await chain;
    const result = publicJobResult(run);
    result.runMode = runMode;
    if (made) Object.assign(result, { route, capsule: publicCapsule(made.public) });
    if (early) result.earlyTests = early.snapshot();
    // Native Supabase Vault secrets: re-encrypt readable vault.decrypted_secrets on Destination with Destination's own pgsodium key.
    // Keep renewTimer alive across copyVaultSecrets so temporary 5-minute Postgres logins cannot expire right before Vault copy.
    if (result.verification === 'match' && copy.source?.dbUrl && copy.target?.dbUrl) {
      try {
        const vaultRes = await copyVaultSecrets({ sourceDbUrl: copy.source.dbUrl, targetDbUrl: copy.target.dbUrl });
        if (vaultRes.total > 0) {
          result.vaultSecrets = { total: vaultRes.total, copied: vaultRes.copied, skipped: vaultRes.skipped };
          note(`vault secrets: ${vaultRes.copied} of ${vaultRes.total} re-encrypted on destination`);
        }
      } catch (error) {
        note(`vault secrets step failed: ${safeCode(error)}`);
      }
    }
    clearInterval(renewTimer);
    // Edge Functions + secret placeholders: only after the database and files matched, only with the copier's own
    // tokens (PAT or sign-in). A copy whose functions did not all arrive identical is never a Match.
    if (result.verification === 'match' && job.signInSession && job.expectRefs) {
      at = 'functions';
      onPhase('functions');
      const started = Date.now();
      try {
        const signIns = job.signInSession.signIns;
        const edge = selfHosted ? await selfHostedEdge({ selfHosted, job, fetchImpl, env, onProgress: onFunctions, preload: fromCapsule?.preloadFunction, note })
          : await copyEdge({ tokens: { source: await signIns.source.token(), target: await signIns.target.token() },
          refs: job.expectRefs, stageDir: env.PB_STAGE_DIR || DEFAULT_STAGE_DIR, cli: env.PB_SUPABASE_CLI || 'supabase', secretValues: job.secretValues === true,
          onProgress: onFunctions, ...(fromCapsule ? { preload: fromCapsule.preloadFunction } : {}) });
        Object.assign(result, publicEdgeCounts(edge));
        if (edge?.functions?.grandHash) {
          const fnGh = edge.functions.grandHash;
          const capBol = made?.public?.billOfLading || null;
          result.billOfLading = capBol
            ? buildValidationBillOfLading({
                jobId,
                route,
                databaseSql: capBol.items?.find(i => i.id === 'database_sql') ? {
                  bytes: capBol.items.find(i => i.id === 'database_sql').bytes,
                  tables: result.rows?.tables ?? null,
                  sourceHash: capBol.items.find(i => i.id === 'database_sql').sourceHash,
                  verifiedHash: capBol.items.find(i => i.id === 'database_sql').verifiedHash,
                } : null,
                restoreDrill: made?.public?.restoreDrill || null,
                edgeFunctions: {
                  count: fnGh.count,
                  fileCount: fnGh.fileCount,
                  allEntrypointsValid: fnGh.allEntrypointsValid,
                  sourceHash: fnGh.source,
                  verifiedHash: fnGh.target,
                  note: `${fnGh.count} function(s) deployed & read back from destination`,
                },
                storageObjects: capBol.items?.find(i => i.id === 'storage_objects') ? {
                  count: capBol.items.find(i => i.id === 'storage_objects').count,
                  bytes: capBol.items.find(i => i.id === 'storage_objects').bytes,
                  sourceHash: capBol.items.find(i => i.id === 'storage_objects').sourceHash,
                  verifiedHash: capBol.items.find(i => i.id === 'storage_objects').verifiedHash,
                } : null,
                encryptedCapsule: capBol.items?.find(i => i.id === 'encrypted_capsule') ? {
                  entries: capBol.items.find(i => i.id === 'encrypted_capsule').count,
                  bytes: capBol.items.find(i => i.id === 'encrypted_capsule').bytes,
                  sourceHash: capBol.items.find(i => i.id === 'encrypted_capsule').sourceHash,
                  verifiedHash: capBol.items.find(i => i.id === 'encrypted_capsule').verifiedHash,
                } : null,
                masterKeyUnlock: capBol.items?.find(i => i.id === 'master_key_unlock') ? {
                  bytes: capBol.items.find(i => i.id === 'master_key_unlock').bytes,
                  sourceHash: capBol.items.find(i => i.id === 'master_key_unlock').sourceHash,
                  verifiedHash: capBol.items.find(i => i.id === 'master_key_unlock').verifiedHash,
                  note: capBol.items.find(i => i.id === 'master_key_unlock').note,
                } : null,
              })
            : buildValidationBillOfLading({
                jobId,
                route,
                edgeFunctions: {
                  count: fnGh.count,
                  fileCount: fnGh.fileCount,
                  allEntrypointsValid: fnGh.allEntrypointsValid,
                  sourceHash: fnGh.source,
                  verifiedHash: fnGh.target,
                  note: `${fnGh.count} function(s) deployed & read back from destination`,
                },
              });
        }
        if (!(selfHosted ? edge.complete : functionsComplete(edge.functions, edge.secrets))) Object.assign(result, { verification: 'fail', error: 'functions_incomplete', phase: 'functions' });
        else if (job.secretValues === true && !secretValuesComplete(edge.secretValues)) Object.assign(result, { verification: 'fail', error: 'secret_values_incomplete', phase: 'functions' });
      } catch (error) {
        // The sealed run log says what really went wrong (bounded codes only): the code, the first problem if a cleanup failure replaced it, and the cleanup detail.
        { const word = v => (typeof v === 'string' && /^[a-z0-9_]{1,64}$/.test(v) ? v : null);
          note(`edge step failed: ${safeCode(error)}${word(error?.originalCode) ? ` (first problem: ${word(error.originalCode)})` : ''}${word(error?.cleanupDetail) ? ` (cleanup: ${word(error.cleanupDetail)})` : ''}${word(error?.cause) ? ` (cli cause: ${word(error.cause)}${Number.isInteger(error?.exitCode) ? `, exit ${error.exitCode}` : ''})` : ''}`); }
        Object.assign(result, { verification: 'fail', error: safeCode(error), phase: 'functions', ...publicEdgeCounts(null), secretValues: error?.secretValues ?? null });
      }
      result.timings.functions = Date.now() - started;
      await chain;
    } else Object.assign(result, publicEdgeCounts(null));
    // Project settings (Auth, Data API, Storage, Realtime, Postgres, SSL, network restrictions): only once the data, files and functions
    // matched, so nothing is applied on the strength of a copy that failed. A refusal here is reported per setting and never changes the
    // Match: the data was already proven equal and settings can be redone.
    if (result.verification === 'match' && selfHosted) {
      result.settings = null;
      note('project settings (sign-in providers, email, API settings) are not copied to a self-hosted server: set them in /opt/supabase-project/.env');
    } else if (result.verification === 'match' && job.signInSession && job.expectRefs) {
      onPhase('settings');
      const started = Date.now();
      try {
        const signIns = job.signInSession.signIns;
        const settings = publicSettings(await copySettings({ tokens: { source: await signIns.source.token(), target: await signIns.target.token() }, refs: job.expectRefs, fetchImpl }));
        result.settings = settings;
        if (settings) note(`settings: ${settings.summary.copied} copied, ${settings.summary.same} already the same, ${settings.summary.needsYou} need you`);
      } catch (error) {
        note(`settings step failed: ${safeCode(error)}`);
        result.settings = null;
      }
      result.timings.settings = Date.now() - started;
      await chain;
    } else result.settings = null;
    // The customer's picking time: reported so it is never billed as runner time (copy-flow copyRuntimeMs).
    if (pickWait !== null) result.timings.pick_wait = pickWait;
    if (selectionSaved !== null) result.selectionSaved = selectionSaved;
    note(`result ${result.verification}${result.error ? ` (${result.error})` : ''}`);
    { const { manifest: _m, ...details } = run || {}; note(`details ${JSON.stringify(details)}`); }
    log(logLine({ event: 'result', jobId, verification: result.verification, error: result.error, rowsMismatched: result.rows.mismatched }));
    // The run took a while, so the manifest uses a fresh attested token. Its failure never changes the copy's result.
    result.manifestSaved = job.options.manifest
      ? await saveManifest({ job, run: { ...run, manifest: manifestData }, runnerKey, provider, getDefaultToken, exchangeToken, fetchImpl, log }) : null;
    // Schedule bundle, before the sign-ins are forgotten: every scheduled run (Supabase rotates refresh tokens), and a
    // live run only with the customer's sealed consent AND a Match (a schedule starts only from a good copy).
    if (job.schedule && job.signInSession && (job.mode === 'scheduled-copy' || (job.keep?.keepSignIn && result.verification === 'match'))) {
      result.scheduleSaved = await keepSchedule(job.keep);
      // Told to the control plane so a schedule is never recorded as a capsule one unless its bundle really carries the capsule (fixed word, no values).
      if (result.scheduleSaved === true && job.route === SCHEDULED_CAPSULE_ROUTE) result.scheduleCapsule = true;
      if (result.scheduleSaved === true) selfHosted?.keepForSync();
    }
    if (made) await made.local.cleanup();
    await closeSignIns(job);
    note('sign-ins closed; this runner will now be deleted');
    await sendLog();
    const sent = await post({ event: 'finish', result }, FINISH_ATTEMPTS);
    if (!sent.ok) log(logLine({ event: 'callback_failed', jobId, status: sent.status }));
    return result.verification === 'match' ? 0 : 1;
  } catch (error) {
    if (renewTimer) clearInterval(renewTimer);
    if (made) await made.local.cleanup().catch(() => {});
    // A scheduled run that stopped part-way still saves the sign-ins it refreshed (the old ones may be retired).
    if (job?.mode === 'scheduled-copy' && job.schedule && job.signInSession && scheduleSaved === null) await keepSchedule(job.keep).catch(() => {});
    await closeSignIns(job);
    forgetEarlySignIns();
    const code = safeCode(error);
    early?.stop(code);
    await chain; // the last test reports reach the customer's screen before the finish does
    if (error?.preflight) { notePreflight(error.preflight); preflightRefused = publicRefused(error.preflight.refused); }
    log(logLine({ event: 'error', jobId, code }));
    // Where it stopped, as fixed words and numbers only (failure-report.mjs): the stage, and the step, side, HTTP status and exit status when known.
    const failure = failureOf(at, error);
    note(`stopped: ${code}${error?.reason ? ` (${String(error.reason).slice(0, 300)})` : ''}`);
    note(`stopped at: ${failure.stage}${failure.step ? `, step ${failure.step}` : ''}${failure.side ? `, ${failure.side === 'source' ? 'source' : 'destination'} project` : ''}${failure.status ? `, HTTP ${failure.status}` : ''}${Number.isInteger(failure.exitCode) ? `, exit ${failure.exitCode}` : ''}${failure.cause ? `, cause ${failure.cause}` : ''}`);
    await sendLog();
    if (job?.callbackUrl && ['copy', 'sealed-copy', 'scheduled-copy'].includes(job.mode)) {
      await postEvent({ callbackUrl: job.callbackUrl, jobToken: job.jobToken, fetchImpl, attempts: FINISH_ATTEMPTS, sleep },
        // phase 'start' when the copy never began: nothing was read or written (control plane: 0 GB, target untouched).
        // Once runCopy began the phase is unknown, which the control plane treats as touched.
        { jobId, eventId: randomUUID(), event: 'finish', result: { verification: 'fail', error: code, ...(copyStarted ? {} : { phase: 'start' }),
          ...(preflightRefused.length ? { refused: preflightRefused } : {}), failure, ...(early ? { earlyTests: early.snapshot() } : {}),
          ...(scheduleSaved !== null ? { scheduleSaved } : {}) } }).catch(() => {});
    }
    return 1;
  }
}
