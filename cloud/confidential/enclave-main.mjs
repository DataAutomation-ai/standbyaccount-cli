/**
 * Confidential Space entrypoint. One job, one backup, then exit.
 *
 * Its only job beyond the normal runner: the capsule passphrase is delivered
 * by the customer straight into this attested image over a sealed session:
 *   GET  /session?nonce=<client nonce> -> { token, pubkey }   token nonces = [client nonce, sha256hex(pubkey)]
 *   POST /passphrase { nonce, enc, ciphertext }                 sealed to pubkey (sealed-box.mjs)
 * The X25519 private key and the passphrase exist only in this process's memory.
 * The passphrase reaches the unchanged engine only as PORTABASE_ENCRYPTION_PASSPHRASE
 * in the child process env (not the container env, so not in token claims). It is
 * never written to disk, logged, or put in the report. No TLS: the client verifies
 * the attestation token and seals to the attested key, so the transport is untrusted.
 *
 * Job (non-secret; the operator can see it): PORTABASE_JOB_JSON or PORTABASE_JOB_URL
 * {
 *   "version": 1, "type": "backup", "nonce": "10-74 chars",
 *   "expectedImageDigest": "sha256:…"            (optional self-check),
 *   "session": { "audience": "https://portabase.dev/passphrase-session", "timeoutSeconds": 1800 },
 *   "release": { "projectNumber", "pool", "provider", "serviceAccount"? }   (only for secretEnv / report upload),
 *   "secretEnv": { "SUPABASE_DB_URL": "projects/…/secrets/…/versions/N", … }   (optional, Secret Manager via WIF),
 *   "config": { portabase config without secrets: projectRef, provider, capture, … },
 *   "payload": { "excludeTables": [], "excludeBuckets": [], "incrementalBinary": false },
 *   "report": { "gcsUri": "gs://bucket/prefix"?, "directory": "/tmp/portabase-report"? },
 *   "spoolDirectory": "/tmp/portabase-spool" | "/dev/shm/portabase-spool",
 *   "handoff": { "relayUrl": "https://…/.netlify/functions/cloud-key-handoff", "runId": "…",
 *                "agentTokenSecret": "projects/…/secrets/…/versions/N" }   (optional, browser key hand-off)
 * }
 *
 * Browser key hand-off (job.handoff, docs/KEY_HANDOFF.md): instead of the /session server, the passphrase
 * AND source credentials arrive from the customer's browser through the Portabase relay via receiveSecrets()
 * (key-handoff-runner.mjs). The Confidential Space token's eat_nonce binds the in-memory ECDH pubkey, the
 * receipt-signing key and jobNonce(job) (the job spec this process actually loaded, so a
 * PORTABASE_JOB_JSON / PORTABASE_JOB_URL override is visible to the browser); the browser pins this image's
 * digest + STABLE support and the job the customer configured before sealing. The runner agent token is
 * released from Secret Manager via WIF (never tee-env: container env values appear in attestation token claims).
 */
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildFreeEngineArgv } from '../runner/engine-job.mjs';
import { assertNonce, getAttestationToken, summarizeClaims, verifyAttestationToken, decodeJwt } from './attestation.mjs';
import { accessSecretVersion, attestedAccessToken, SECRET_VERSION_PATTERN } from './release-secret.mjs';
import { generateRecipient, open, receiptFor, SUITE } from './sealed-box.mjs';
import { receiveSecrets, HANDOFF_AUDIENCE } from './key-handoff-runner.mjs';
import { HANDOFF_SUITE, RUN_ID_RE } from '../../src/lib/key-handoff.js';

const ENGINE = fileURLToPath(new URL('../../utility/portabase.mjs', import.meta.url));
export const STS_AUDIENCE = 'https://sts.googleapis.com';
// Report token audience is deliberately NOT accepted by the WIF provider, so a
// published attestation.jwt can be verified but never exchanged for secrets.
export const REPORT_AUDIENCE = 'https://portabase.dev/confidential-report';
export const SESSION_AUDIENCE = 'https://portabase.dev/passphrase-session';
export const DEFAULT_SESSION_PORT = 8443;
const PASSPHRASE_ENV = 'PORTABASE_ENCRYPTION_PASSPHRASE';
// Engine credentials that may be released from Secret Manager. Never the passphrase.
export const SECRET_ENV_KEYS = Object.freeze([
  'SUPABASE_URL', 'SUPABASE_DB_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_ACCESS_TOKEN',
  'DROPBOX_ACCESS_TOKEN', 'DROPBOX_REFRESH_TOKEN', 'DROPBOX_CLIENT_ID',
  'GOOGLE_DRIVE_ACCESS_TOKEN', 'GOOGLE_DRIVE_REFRESH_TOKEN', 'GOOGLE_DRIVE_CLIENT_ID',
  'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_REGION',
]);
const SPOOL_ROOTS = ['/tmp/', '/dev/shm/'];
const MAX_SESSIONS = 32;
const MAX_BODY_BYTES = 8192;

const fail = code => { throw Object.assign(new Error(code), { code }); };

export async function loadJob(env = process.env, { fetchImpl = globalThis.fetch } = {}) {
  let job;
  if (env.PORTABASE_JOB_JSON) {
    try { job = JSON.parse(env.PORTABASE_JOB_JSON); } catch { fail('invalid_job_json'); }
  } else if (env.PORTABASE_JOB_URL) {
    const url = new URL(env.PORTABASE_JOB_URL);
    if (url.protocol !== 'https:' || url.username || url.password) fail('invalid_job_url');
    const response = await fetchImpl(url, { redirect: 'error' });
    if (!response.ok) fail('job_fetch_failed');
    job = await response.json();
  } else fail('job_required');
  return validateJob(job, env);
}

export function validateJob(job, env = {}) {
  if (!job || typeof job !== 'object' || job.version !== 1) fail('invalid_job');
  // Restore/replay would decrypt into an operator-chosen target; out of scope here.
  if (job.type !== 'backup') fail('unsupported_job_type');
  const nonce = env.PORTABASE_NONCE || job.nonce;
  if (env.PORTABASE_NONCE && job.nonce && env.PORTABASE_NONCE !== job.nonce) fail('nonce_mismatch');
  assertNonce(nonce);
  if (job.expectedImageDigest !== undefined && !/^sha256:[a-f0-9]{64}$/.test(job.expectedImageDigest)) fail('invalid_expected_digest');
  const release = job.release || {};
  if (release.secretVersion || release.kmsKey) fail('passphrase_via_session_only');
  const secretEnv = job.secretEnv || {};
  for (const [key, ref] of Object.entries(secretEnv)) {
    if (!SECRET_ENV_KEYS.includes(key)) fail('secret_env_not_allowed');
    if (!SECRET_VERSION_PATTERN.test(ref)) fail('invalid_secret_version');
  }
  const config = job.config;
  if (!config || typeof config !== 'object' || !/^[a-z0-9]{20}$/.test(config.projectRef || '') || !config.provider?.type) fail('invalid_job_config');
  const spool = resolve(job.spoolDirectory || '/tmp/portabase-spool');
  if (!SPOOL_ROOTS.some(root => spool.startsWith(root))) fail('invalid_spool_directory');
  const reportDir = resolve(job.report?.directory || '/tmp/portabase-report');
  if (!SPOOL_ROOTS.some(root => reportDir.startsWith(root))) fail('invalid_report_directory');
  const gcsUri = job.report?.gcsUri;
  if (gcsUri !== undefined && !/^gs:\/\/[a-z0-9][a-z0-9._-]{1,220}(\/[A-Za-z0-9._\/-]*)?$/.test(gcsUri)) fail('invalid_report_gcs_uri');
  let handoff;
  if (job.handoff !== undefined) {
    const { relayUrl, runId, agentTokenSecret } = job.handoff || {};
    if (typeof relayUrl !== 'string' || !/^https:\/\/[^/@\s]+\//.test(relayUrl)) fail('invalid_handoff_relay_url');
    if (!RUN_ID_RE.test(runId || '')) fail('invalid_run_id');
    if (!SECRET_VERSION_PATTERN.test(agentTokenSecret || '')) fail('invalid_agent_token_secret');
    handoff = { relayUrl, runId, agentTokenSecret };
  }
  if ((Object.keys(secretEnv).length || gcsUri || handoff) && !(release.projectNumber && release.pool && release.provider)) fail('release_required');
  const audience = job.session?.audience ?? SESSION_AUDIENCE;
  // A session token is handed to anyone who asks; it must never be exchangeable at STS/WIF.
  if (typeof audience !== 'string' || !/^https:\/\//.test(audience) || /sts\.googleapis\.com|iam\.googleapis\.com/.test(audience)) fail('invalid_session_audience');
  const timeoutSeconds = job.session?.timeoutSeconds ?? 1800;
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 30 || timeoutSeconds > 3600) fail('invalid_session_timeout');
  return { ...job, nonce, release, secretEnv, spool, reportDir, session: { audience, timeoutSeconds }, handoff };
}

/** Engine config: the job's, with the passphrase env and spool pinned here. */
export function engineConfig(job, spoolDir) {
  return {
    ...job.config,
    backupDirectory: join(spoolDir, 'capsules'),
    statusDirectory: join(spoolDir, 'status'),
    encryption: { ...(job.config.encryption || {}), passphraseEnv: PASSPHRASE_ENV },
    cloud: { ...(job.config.cloud || {}), enabled: false },
  };
}

export function engineArgv(job) {
  const payload = job.payload || {};
  const argv = buildFreeEngineArgv({
    command: 'backup',
    excludeTableData: (payload.excludeTables || []).join(','),
    excludeBuckets: (payload.excludeBuckets || []).join(','),
    incrementalBinary: payload.incrementalBinary === true,
    skipUnchangedFiles: payload.skipUnchangedFiles !== false,
  });
  argv[0] = process.execPath;
  argv[1] = ENGINE;
  argv.push('--json');
  return argv;
}

/**
 * Minimal child env: nothing from the launcher except PATH, plus released values.
 * `passphrase` is a string here only because spawn env values must be strings.
 */
export function engineEnv({ config, passphrase, secrets, spoolDir, base = process.env }) {
  return {
    PATH: base.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: spoolDir,
    TMPDIR: spoolDir,
    NODE_ENV: 'production',
    PORTABASE_PROJECT_REF: config.projectRef,
    PORTABASE_RUNTIME_CONFIG: JSON.stringify(config),
    ...secrets,
    [PASSPHRASE_ENV]: passphrase,
  };
}

/** Last JSON line printed by `backup --json` is the engine's result state. */
export function parseEngineResult(stdout) {
  const lines = stdout.split(/\r?\n/).map(line => line.trim()).filter(line => line.startsWith('{') && line.endsWith('}'));
  for (let i = lines.length - 1; i >= 0; i--) {
    try { const value = JSON.parse(lines[i]); if (value && 'state' in value) return value; } catch { /* not ours */ }
  }
  return null;
}

export function runEngine(argv, { env, cwd, spawnImpl = spawn }) {
  return new Promise((resolveRun, reject) => {
    const child = spawnImpl(argv[0], argv.slice(1), { cwd, env, stdio: ['ignore', 'pipe', 'inherit'] });
    let stdout = '';
    child.stdout.on('data', chunk => { stdout += chunk; process.stdout.write(chunk); });
    child.once('error', reject);
    child.once('close', code => resolveRun({ code, stdout }));
  });
}

export function buildReport({ job, claims, startedAt, timings, result, code, delivery }) {
  return {
    kind: 'portabase.confidential-run',
    version: 1,
    status: code === 0 ? 'succeeded' : 'failed',
    engineExitCode: code,
    projectRef: job.config.projectRef,
    nonce: job.nonce,
    imageDigest: claims.submods?.container?.image_digest ?? null,
    attestation: summarizeClaims(claims),
    attestationArtifact: 'attestation.jwt',
    attestationAudience: REPORT_AUDIENCE,
    capsule: result?.capsule ?? null,
    state: result?.state ?? null,
    bytes: Number.isSafeInteger(result?.sizeBytes) ? result.sizeBytes : null,
    capsuleHash: result?.capsuleHash ?? null,
    manifestHash: result?.manifestHash ?? null,
    destinations: result?.destination ? [{ kind: result.destinationKind ?? job.config.provider.type,
      location: result.destination, verified: Boolean(result.destinationVerified) }] : [],
    // Attested: sessionPublicKeyHash and passphraseReceipt are also nonces in attestation.jwt.
    passphraseSource: delivery.handoff
      ? { keyHandoff: { suite: HANDOFF_SUITE, audience: HANDOFF_AUDIENCE, runId: delivery.handoff.runId,
        sessionPublicKeyHash: delivery.publicKeyHash, passphraseReceipt: delivery.receipt, jobHash: delivery.handoff.jobHash ?? null } }
      : { sealedSession: { suite: SUITE, audience: job.session.audience, sessionNonce: delivery.nonce,
        sessionPublicKeyHash: delivery.publicKeyHash, passphraseReceipt: delivery.receipt } },
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date().toISOString(),
    timingsMs: timings,
  };
}

async function uploadGcs(accessToken, gcsUri, name, body, contentType, { fetchImpl = globalThis.fetch } = {}) {
  const [, bucket, prefix = ''] = gcsUri.match(/^gs:\/\/([^/]+)\/?(.*)$/);
  const object = [prefix.replace(/\/$/, ''), name].filter(Boolean).join('/');
  const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(bucket)}/o?uploadType=media&ifGenerationMatch=0&name=${encodeURIComponent(object)}`;
  const response = await fetchImpl(url, { method: 'POST', redirect: 'error',
    headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': contentType }, body });
  if (!response.ok) fail(`report_upload_failed_${response.status}`);
  return `gs://${bucket}/${object}`;
}

const json = (res, status, body) => {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
};

function readBody(req) {
  return new Promise((resolveBody, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) { req.destroy(); reject(Object.assign(new Error('body_too_large'), { code: 'body_too_large' })); }
      else chunks.push(chunk);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** Same floor the engine enforces, plus no control characters that would break env handoff. */
export function validPassphrase(buffer) {
  if (buffer.length < 16 || buffer.length > 1024 || buffer.includes(0) || buffer.includes(10) || buffer.includes(13)) return false;
  try { new TextDecoder('utf-8', { fatal: true }).decode(buffer); return true; } catch { return false; }
}

/**
 * Serve the sealed passphrase session until one valid passphrase arrives.
 * Resolves { passphrase: Buffer, nonce, publicKeyHash, receipt }. Accepts exactly one passphrase;
 * a later POST gets 409, so a customer whose submit is refused knows someone else got there first.
 */
export function receivePassphrase({ audience, timeoutSeconds, port = DEFAULT_SESSION_PORT, host = '0.0.0.0',
  getToken = getAttestationToken, onListening } = {}) {
  const recipient = generateRecipient();
  const issued = new Set();
  let done = false;
  let server;
  return new Promise((resolveSession, reject) => {
    const finish = (error, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      server.close();
      if (error) reject(error); else resolveSession(value);
    };
    const timer = setTimeout(() => finish(Object.assign(new Error('session_timeout'), { code: 'session_timeout' })), timeoutSeconds * 1000);
    server = createServer(async (req, res) => {
      try {
        const url = new URL(req.url, 'http://enclave');
        if (done) return json(res, 409, { error: 'passphrase_already_received' });
        if (req.method === 'GET' && url.pathname === '/session') {
          const nonce = url.searchParams.get('nonce');
          try { assertNonce(nonce); } catch { return json(res, 400, { error: 'invalid_nonce' }); }
          if (nonce === recipient.publicKeyHash) return json(res, 400, { error: 'invalid_nonce' });
          if (!issued.has(nonce) && issued.size >= MAX_SESSIONS) return json(res, 429, { error: 'too_many_sessions' });
          issued.add(nonce);
          const token = await getToken(audience, [nonce, recipient.publicKeyHash]);
          return json(res, 200, { token, pubkey: recipient.publicKey.toString('base64url'), suite: SUITE, nonce });
        }
        if (req.method === 'POST' && url.pathname === '/passphrase') {
          let body;
          try { body = JSON.parse((await readBody(req)).toString('utf8')); } catch { return json(res, 400, { error: 'invalid_body' }); }
          if (!issued.has(body?.nonce)) return json(res, 400, { error: 'unknown_session_nonce' });
          let passphrase;
          try { passphrase = open(body, recipient, body.nonce); } catch { return json(res, 400, { error: 'sealed_box_open_failed' }); }
          if (!validPassphrase(passphrase)) { passphrase.fill(0); return json(res, 400, { error: 'invalid_capsule_passphrase' }); }
          if (done) { passphrase.fill(0); return json(res, 409, { error: 'passphrase_already_received' }); }
          const receipt = receiptFor(body.enc);
          json(res, 200, { accepted: true, receipt });
          return finish(null, { passphrase, nonce: body.nonce, publicKeyHash: recipient.publicKeyHash, receipt });
        }
        return json(res, 404, { error: 'not_found' });
      } catch (error) {
        // Codes only; request bodies and tokens never reach logs.
        if (!res.headersSent) json(res, 500, { error: error.code || 'unexpected_error' });
      }
    });
    server.on('error', error => finish(error));
    server.listen(port, host, () => onListening?.(server.address()));
  });
}

/**
 * Browser key hand-off into this attested image: receiveSecrets() with the Confidential Space launcher token,
 * whose eat_nonce = [keyNonce(enclave pubkey), signingKeyNonce(receipt key), jobNonce(job)]. The browser verifies
 * digest + STABLE + nonces (including that `job` is the job the customer configured) before sealing.
 * Resolves like receivePassphrase(), plus allowlisted engine credentials. Nothing here logs or writes values.
 */
export async function receiveHandoff(handoff, { agentToken, job, getToken = getAttestationToken, fetchImpl = globalThis.fetch,
  timeoutSeconds = 1800, pollMs, receive = receiveSecrets } = {}) {
  const { secrets: delivered, enclaveKeyHash, receipt, jobHash } = await receive({ relayUrl: handoff.relayUrl, runId: handoff.runId,
    agentToken, job, audience: HANDOFF_AUDIENCE, tokenProvider: getToken, fetchImpl, timeoutMs: timeoutSeconds * 1000,
    ...(pollMs ? { pollMs } : {}) });
  const credentials = {};
  try {
    for (const [key, value] of Object.entries(delivered.credentials || {})) {
      if (!SECRET_ENV_KEYS.includes(key)) fail('credential_not_allowed');
      if (typeof value !== 'string' || /[\0\r\n]/.test(value)) fail('invalid_credential');
      credentials[key] = value;
    }
    const passphrase = Buffer.from(String(delivered.capsulePassphrase), 'utf8');
    if (!validPassphrase(passphrase)) { passphrase.fill(0); fail('invalid_capsule_passphrase'); }
    return { passphrase, credentials, publicKeyHash: enclaveKeyHash, receipt, handoff: { runId: handoff.runId, ...(jobHash ? { jobHash } : {}) } };
  } catch (error) {
    for (const key of Object.keys(credentials)) delete credentials[key];
    throw error;
  } finally {
    delivered.capsulePassphrase = '';
    delivered.credentials = {};
  }
}

export async function main({ env = process.env, fetchImpl = globalThis.fetch, getToken = getAttestationToken,
  verifyToken = verifyAttestationToken, spawnImpl, onListening, host, handoffPollMs } = {}) {
  const startedAt = Date.now();
  const timings = {};
  const lap = (name, since) => { timings[name] = Date.now() - since; };
  const job = await loadJob(env, { fetchImpl });
  const port = env.PORTABASE_SESSION_PORT ? Number(env.PORTABASE_SESSION_PORT) : DEFAULT_SESSION_PORT;
  if (!Number.isInteger(port) || port < 0 || port > 65535) fail('invalid_session_port');

  // Optional: engine credentials from Secret Manager via WIF (STS-audience token, memory only).
  let t = Date.now();
  const secrets = {};
  let selfDigest;
  let agentToken;
  if (Object.keys(job.secretEnv).length || job.handoff) {
    const releaseToken = await getToken(STS_AUDIENCE, job.nonce);
    selfDigest = decodeJwt(releaseToken).claims.submods?.container?.image_digest;
    await verifyToken(releaseToken, { expectedDigest: job.expectedImageDigest || selfDigest, audience: STS_AUDIENCE, nonce: job.nonce, fetchImpl });
    const accessToken = await attestedAccessToken(releaseToken, job.release, { fetchImpl });
    for (const [key, ref] of Object.entries(job.secretEnv)) secrets[key] = await accessSecretVersion(accessToken, ref, { fetchImpl });
    if (job.handoff) agentToken = await accessSecretVersion(accessToken, job.handoff.agentTokenSecret, { fetchImpl });
    lap('release', t);
  }

  t = Date.now();
  let delivery;
  if (job.handoff) {
    try {
      delivery = await receiveHandoff(job.handoff, { agentToken, job, getToken, fetchImpl,
        timeoutSeconds: job.session.timeoutSeconds, pollMs: handoffPollMs });
    } finally { agentToken = undefined; }
    // Customer-delivered credentials win over operator-released ones.
    Object.assign(secrets, delivery.credentials);
    for (const key of Object.keys(delivery.credentials)) delete delivery.credentials[key];
    lap('keyHandoff', t);
  } else {
    delivery = await receivePassphrase({ ...job.session, port, host, getToken, onListening });
    lap('passphraseSession', t);
  }
  const { passphrase } = delivery;

  let run;
  let spoolDir;
  try {
    await mkdir(job.spool, { recursive: true, mode: 0o700 });
    spoolDir = await mkdtemp(join(job.spool, 'run-'));
    t = Date.now();
    const config = engineConfig(job, spoolDir);
    run = await runEngine(engineArgv(job), { cwd: spoolDir, spawnImpl,
      env: engineEnv({ config, passphrase: passphrase.toString('utf8'), secrets, spoolDir, base: env }) });
    lap('engine', t);
  } finally {
    passphrase.fill(0);
    for (const key of Object.keys(secrets)) delete secrets[key];
    // Plaintext staging and the local encrypted copy go away with the run.
    if (spoolDir) await rm(spoolDir, { recursive: true, force: true });
  }

  // Report token: non-exchangeable audience; nonces bind the job, the session key and the accepted box.
  const reportNonces = [job.nonce, delivery.publicKeyHash, delivery.receipt];
  const reportToken = await getToken(REPORT_AUDIENCE, reportNonces);
  selfDigest ??= decodeJwt(reportToken).claims.submods?.container?.image_digest;
  const claims = await verifyToken(reportToken, { expectedDigest: job.expectedImageDigest || selfDigest,
    audience: REPORT_AUDIENCE, nonces: reportNonces, fetchImpl });

  const result = parseEngineResult(run.stdout);
  const report = buildReport({ job, claims, startedAt, timings, result, code: run.code, delivery });
  const reportJson = `${JSON.stringify(report, null, 2)}\n`;
  await mkdir(job.reportDir, { recursive: true, mode: 0o700 });
  await writeFile(join(job.reportDir, 'report.json'), reportJson, { mode: 0o600 });
  await writeFile(join(job.reportDir, 'attestation.jwt'), `${reportToken}\n`, { mode: 0o600 });
  const uploaded = [];
  if (job.report?.gcsUri) {
    const prefix = `${job.report.gcsUri.replace(/\/$/, '')}/${report.capsule || `run-${startedAt}`}`;
    const token = await attestedAccessToken(await getToken(STS_AUDIENCE, job.nonce), job.release, { fetchImpl });
    uploaded.push(await uploadGcs(token, prefix, 'report.json', reportJson, 'application/json', { fetchImpl }));
    uploaded.push(await uploadGcs(token, prefix, 'attestation.jwt', `${reportToken}\n`, 'application/jwt', { fetchImpl }));
  }
  console.log(`@portabase-confidential ${JSON.stringify({ status: report.status, capsule: report.capsule, bytes: report.bytes,
    imageDigest: report.imageDigest, reportDirectory: job.reportDir, uploaded })}`);
  return { report, uploaded, code: run.code };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(({ code }) => { process.exitCode = code === 0 ? 0 : 1; }).catch(error => {
    // Codes only: never print error objects that might carry request context.
    console.error(`confidential run failed: ${error.code || 'unexpected_error'}`);
    process.exitCode = 1;
  });
}
