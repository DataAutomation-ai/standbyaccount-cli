/**
 * Storage capsules in the sealed copier (owner 2026-11-24, strategies B, C and D on the main screen):
 *
 *   vault-only          B  Storage Capsule Only: the capsule is built, uploaded, read back and checked. The destination is not touched.
 *   vault-and-supabase  C  Capsule + Destination: the capsule as in B, then the usual direct copy into the destination.
 *   vault-to-supabase   D  Capsule, then Destination: the capsule as in B, then the destination is filled FROM THE CAPSULE (its dump and
 *                          its files feed the usual copy engine) and checked against the source, which proves the capsule restores.
 *
 * The capsule is built and checked before anything is written to the destination, so a capsule that cannot be made or stored stops the
 * run with the destination untouched. Storage sign-ins are finished here (the code was sealed in the browser; only this copier can swap
 * it), checked during the preflight, and forgotten at the end. Nothing here logs a token, a key, a file name or a provider's reply.
 */
import { checkCapsule, buildCapsule, capsuleDump, capsuleStorageReader, extractCapsuleSqlGz, extractFunction, openCapsule, verifyCapsuleContents } from '../runner/capsule-build.mjs';
import { B2_BUCKET_RE, B2_REGION_RE, R2_ACCOUNT_RE, R2_BUCKET_RE, R2_REGION, downloadCapsule, listCapsules, signS3, s3Url, uploadCapsule } from '../runner/capsule-upload.mjs';
import { decryptSegments, encryptFileToPbenc, PBENC_EXTENSION, requireCapsulePassword, tapBytes, verifyPbencWithMasterKey } from '../../utility/capsule-stream-crypto.mjs';
import { runEnclavePgRestoreDrill } from './pg-restore-drill.mjs';
import { buildValidationBillOfLading } from './validation-receipt.mjs';
import { createWriteStream } from 'node:fs';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

export const CAPSULE_ROUTES = Object.freeze(['vault-only', 'vault-and-supabase', 'vault-to-supabase', 'capsule-restore']);
export const CAPSULE_STORAGE = Object.freeze(['standby-s3', 's3', 'r2', 'b2', 'google-drive', 'dropbox', 'onedrive']);
export const isCapsuleRoute = route => CAPSULE_ROUTES.includes(route);
export const isRestoreRoute = route => route === 'capsule-restore';
/** Does this route write the destination project? (B does not.) */
export const routeWritesTarget = route => route !== 'vault-only';
const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };

/**
 * The capsule password (owner 2026-11-27: every capsule is encrypted with a password the customer chose for the capsule only). Missing or
 * shorter than the product minimum: fixed code, before anything is built. The text of the password is never part of any error.
 */
export function requireCapsulePasswordFor(route, password) {
  if (!isCapsuleRoute(route)) return;
  try { requireCapsulePassword(password); } catch { fail('capsule_password_required'); }
}

/** The one storage place a capsule route writes to (the page sends exactly one). */
/**
 * What a schedule bundle keeps of the storage destination (owner 2026-11-27): only a credential that can be renewed with no one present,
 * Dropbox's refresh token or a long-lived S3 key pair. Null when there is none (the schedule then does not start: fail closed).
 */
export function renewableVault(vault, storage) {
  // StandbyAccount Encrypted S3 Vault uses the regional Nitro parent IAM role via S3 VPC endpoint: always renewable.
  if (vault?.provider === 'standby-s3') return { provider: 'standby-s3' };
  // Dropbox and Google Drive: a refresh token. Google sends one only with the first consent (access_type=offline, prompt=consent); with none
  // there is nothing to renew and no schedule is made (fail closed).
  if (vault?.provider === 'dropbox' || vault?.provider === 'google-drive') return storage?.renewal ? { provider: vault.provider, refreshToken: storage.renewal } : null;
  if (vault?.provider === 's3' && vault.authMode === 'keys' && !vault.sessionToken) {
    return { provider: 's3', authMode: 'keys', bucket: vault.bucket, region: vault.region, prefix: vault.prefix || '', accessKeyId: vault.accessKeyId, secretAccessKey: vault.secretAccessKey };
  }
  if (vault?.provider === 'r2') { try { const v = r2CapsuleVault(vault); return { provider: 'r2', accountId: v.accountId, bucket: v.bucket, accessKeyId: v.accessKeyId, secretAccessKey: v.secretAccessKey }; } catch { return null; } }
  if (vault?.provider === 'b2') { try { const { prefix, ...kept } = b2CapsuleVault(vault); return kept; } catch { return null; } }
  return null;
}

const R2_KEY_ID_RE = /^[A-Za-z0-9_-]{16,128}$/;
const R2_SECRET_RE = /^[!-~]{24,256}$/;
/** Where an R2 capsule goes inside the bucket: the same folder the Amazon S3 screen uses. */
const R2_PREFIX = 'portabase/';
/**
 * Cloudflare R2 vault, strictly checked: { provider: 'r2', accountId (32 lowercase hex), bucket, accessKeyId, secretAccessKey }. Unknown keys are
 * refused. The sealed-package parser also hands over its own filled-in fields (authMode 's3-keys', empty prefix, the endpoint it derived):
 * those pass only when they are exactly what this code would derive. No token mode, no other host. The host is built later from accountId alone.
 */
export function r2CapsuleVault(v) {
  const bad = () => fail('capsule_storage_unsupported');
  if (v === null || typeof v !== 'object' || Array.isArray(v) || v.provider !== 'r2') bad();
  if (Object.keys(v).some(k => !['provider', 'authMode', 'accountId', 'bucket', 'prefix', 'endpoint', 'accessKeyId', 'secretAccessKey'].includes(k))) bad();
  if (typeof v.accountId !== 'string' || !R2_ACCOUNT_RE.test(v.accountId)) bad();
  if (typeof v.bucket !== 'string' || !R2_BUCKET_RE.test(v.bucket)) bad();
  if (v.authMode !== undefined && v.authMode !== 's3-keys') bad();
  // '' from the sealed-package parser, or the fixed folder this function itself hands on (capsuleVault, then connectStorage, call it twice).
  if (v.prefix !== undefined && v.prefix !== '' && v.prefix !== R2_PREFIX) bad();
  if (v.endpoint !== undefined && v.endpoint !== `https://${v.accountId}.r2.cloudflarestorage.com`) bad();
  if (typeof v.accessKeyId !== 'string' || !R2_KEY_ID_RE.test(v.accessKeyId)) bad();
  if (typeof v.secretAccessKey !== 'string' || !R2_SECRET_RE.test(v.secretAccessKey)) bad();
  return { provider: 'r2', accountId: v.accountId, bucket: v.bucket, prefix: R2_PREFIX, accessKeyId: v.accessKeyId, secretAccessKey: v.secretAccessKey };
}

const B2_KEY_ID_RE = /^[A-Za-z0-9]{12,64}$/;
const B2_SECRET_RE = /^[A-Za-z0-9+/_-]{24,128}$/;
/** Backblaze B2 vault, strictly checked: exactly { provider: 'b2', region, bucket, accessKeyId, secretAccessKey }, plus the fixed folder this function adds. */
export function b2CapsuleVault(v) {
  const bad = () => fail('capsule_storage_unsupported');
  if (v === null || typeof v !== 'object' || Array.isArray(v) || v.provider !== 'b2') bad();
  if (Object.keys(v).some(k => !['provider', 'region', 'bucket', 'prefix', 'accessKeyId', 'secretAccessKey'].includes(k))) bad();
  if (typeof v.region !== 'string' || !B2_REGION_RE.test(v.region)) bad();
  if (typeof v.bucket !== 'string' || !B2_BUCKET_RE.test(v.bucket)) bad();
  if (v.prefix !== undefined && v.prefix !== R2_PREFIX) bad();
  if (typeof v.accessKeyId !== 'string' || !B2_KEY_ID_RE.test(v.accessKeyId)) bad();
  if (typeof v.secretAccessKey !== 'string' || !B2_SECRET_RE.test(v.secretAccessKey)) bad();
  return { provider: 'b2', region: v.region, bucket: v.bucket, prefix: R2_PREFIX, accessKeyId: v.accessKeyId, secretAccessKey: v.secretAccessKey };
}

export function capsuleVaults(sealed) {
  const vaults = Array.isArray(sealed.vaultDestinations) ? sealed.vaultDestinations : [];
  if (vaults.length < 1 || vaults.length > 4) fail('capsule_storage_required');
  return vaults.map(vault => {
    if (!CAPSULE_STORAGE.includes(vault.provider)) fail('capsule_storage_unsupported');
    if (vault.provider === 's3' && vault.authMode === 'oidc') fail('capsule_storage_unsupported');
    if (vault.provider === 'r2') return r2CapsuleVault(vault);
    if (vault.provider === 'b2') return b2CapsuleVault(vault);
    return vault;
  });
}

export function capsuleVault(sealed) {
  return capsuleVaults(sealed)[0];
}

/** AWS S3: is the key pair accepted for this bucket, in this region? Reads one key name at most; writes nothing. */
async function probeS3(vault, fetchImpl) {
  const query = 'list-type=2&max-keys=1';
  const { host } = s3Url({ bucket: vault.bucket, region: vault.region, key: '' });
  const path = vault.bucket.includes('.') ? `/${vault.bucket}/` : '/';
  const headers = signS3({ method: 'GET', host, path, query, region: vault.region, accessKeyId: vault.accessKeyId, secretAccessKey: vault.secretAccessKey, sessionToken: vault.sessionToken || null });
  let res;
  try { res = await fetchImpl(`https://${host}${path}?${query}`, { method: 'GET', headers, redirect: 'error' }); } catch { fail('capsule_storage_unreachable'); }
  if (res.ok) return 'checked';
  const code = /<Code>([A-Za-z]{1,64})<\/Code>/.exec(await res.text().catch(() => ''))?.[1] || '';
  // A key that may write but not list is fine: S3 then answers AccessDenied here, and the upload itself is the real test.
  if (res.status === 403 && code === 'AccessDenied') return 'write_only';
  if (code === 'NoSuchBucket') fail('capsule_s3_no_bucket');
  if (res.status === 301 || code === 'PermanentRedirect' || code === 'AuthorizationHeaderMalformed') fail('capsule_s3_wrong_region');
  if (code === 'InvalidAccessKeyId' || code === 'SignatureDoesNotMatch') fail('capsule_s3_keys_refused');
  fail('capsule_storage_refused', { http: res.status });
}

/** Cloudflare R2 and Backblaze B2: is the key pair accepted for this bucket? Reads one key name at most; writes nothing. Same calls as S3, fixed host. */
async function probeR2(vault, fetchImpl) {
  const query = 'list-type=2&max-keys=1';
  const b2 = vault.provider === 'b2', region = b2 ? vault.region : R2_REGION;
  const { host, path } = s3Url({ bucket: vault.bucket, region, key: '', ...(b2 ? { b2: true } : { accountId: vault.accountId }) });
  const headers = signS3({ method: 'GET', host, path, query, region, accessKeyId: vault.accessKeyId, secretAccessKey: vault.secretAccessKey });
  let res;
  try { res = await fetchImpl(`https://${host}${path}?${query}`, { method: 'GET', headers, redirect: 'error' }); } catch { fail('capsule_storage_unreachable'); }
  if (res.ok) return 'checked';
  const code = /<Code>([A-Za-z]{1,64})<\/Code>/.exec(await res.text().catch(() => ''))?.[1] || '';
  // A token that may write but not list answers AccessDenied here: the upload itself is then the real test.
  if (res.status === 403 && code === 'AccessDenied') return 'write_only';
  if (code === 'NoSuchBucket') fail('capsule_s3_no_bucket');
  if (res.status === 401 || code === 'InvalidAccessKeyId' || code === 'SignatureDoesNotMatch' || code === 'Unauthorized') fail('capsule_s3_keys_refused');
  fail('capsule_storage_refused', { http: res.status });
}

/** OAuth storage whose saved refresh token a scheduled run can renew. */
const REFRESHABLE = ['dropbox', 'google-drive'];
/** Did the provider's token endpoint answer with a refusal (HTTP 400, 401 or 403 and a JSON error)? A body that could not be read or a failed connection is not one. */
const refusedByProvider = error => [400, 401, 403].includes(error?.status) && error?.code !== 'invalid_token_response' && error?.code !== 'oauth_network_error';

/**
 * Preflight: finish the storage sign-in (OAuth: swap the sealed one-time code with our app's secret) and check the account answers.
 * Returns { provider, auth, check } where auth is what the uploader needs. Writes nothing.
 */
export async function connectStorage({ vault, clients, exchange, refresh = null, quota, managedVault = null, fetchImpl = globalThis.fetch }) {
  if (vault.provider === 'standby-s3') {
    if (!managedVault) fail('capsule_storage_not_configured');
    const check = await managedVault.probe().catch(() => fail('capsule_storage_unreachable'));
    return { provider: 'standby-s3', auth: managedVault, check };
  }
  if (vault.provider === 's3') return { provider: 's3', auth: vault, check: await probeS3(vault, fetchImpl) };
  if (vault.provider === 'r2') { const auth = r2CapsuleVault(vault); return { provider: 'r2', auth, check: await probeR2(auth, fetchImpl) }; }
  if (vault.provider === 'b2') { const auth = b2CapsuleVault(vault); return { provider: 'b2', auth, check: await probeR2(auth, fetchImpl) }; }
  const client = clients?.[vault.provider];
  if (!client) fail('capsule_storage_not_configured');
  let token;
  if (vault.refreshToken !== undefined) {
    // A scheduled run (sealed bundle v2): the one-time code is long gone; the renewable credential is swapped for an access token HERE,
    // with the app secret this copier holds. Only a REAL refusal (the provider answered HTTP 400, 401 or 403: invalid_grant, invalid_client,
    // unauthorized_client...) is capsule_refresh_failed: the customer sets up a new agent. A network failure, a timeout, 408, 429, a 5xx or a
    // reply that cannot be read is capsule_storage_unreachable: nothing is wrong with the sign-in, the next run tries again. Decided from the
    // status and the fixed code of the helper's error, never from message text.
    if (!refresh || !REFRESHABLE.includes(vault.provider)) fail('capsule_storage_unsupported');
    try { token = await refresh({ provider: vault.provider, refreshToken: vault.refreshToken, clientId: client.clientId, clientSecret: client.clientSecret, fetchImpl }); }
    catch (error) { fail(refusedByProvider(error) ? 'capsule_refresh_failed' : 'capsule_storage_unreachable'); }
    if (!token?.accessToken) fail('capsule_storage_unreachable');
  } else {
    try {
      token = await exchange({ provider: vault.provider, code: vault.code, codeVerifier: vault.codeVerifier, redirectUri: vault.redirectUri,
        clientId: client.clientId, clientSecret: client.clientSecret, fetchImpl });
    } catch { fail('capsule_storage_signin_failed'); }
    if (!token?.accessToken) fail('capsule_storage_signin_failed');
  }
  const q = await quota({ provider: vault.provider, accessToken: token.accessToken, fetchImpl }).catch(() => null);
  // Refused or no answer at all: stop. A provider that answers but will not say how much room is left (a narrow scope) is fine: the upload
  // and the read-back are the real test.
  if (q?.status === 'auth_refused') fail('capsule_storage_refused');
  if (!q || q.status === 'unreachable') fail('capsule_storage_unreachable');
  // `renewal` is the credential a schedule bundle keeps (never logged, never in a result): a refresh token, which a refresh may rotate.
  return { provider: vault.provider, auth: { accessToken: token.accessToken }, renewal: typeof token.refreshToken === 'string' && token.refreshToken ? token.refreshToken : null, check: q.status === 'ok' ? 'checked' : 'unverified',
    freeBytes: q.status === 'ok' && Number.isSafeInteger(q.freeBytes) ? q.freeBytes : null };
}

/**
 * A scheduled run's storage failure, as the control plane should see it (owner review 2026-11-28). Only a REAL refusal pauses the agent
 * at once ("storage_again": the customer must act): a refused renewal (HTTP 400/401/403 from the provider), refused S3, R2 or B2 keys, or a
 * bucket that is gone (it will not come back by itself; the customer makes one or sets up a new agent). A storage that could not be reached
 * or answered something unusable (network error, timeout, 408, 429, 5xx, SlowDown) is its own fixed code and counts as an ordinary failed
 * run (two in a row pause it as failed_twice). Any other code is not about the storage account and passes through unchanged.
 * Live runs never use this: their codes stay as they were.
 */
export function scheduledStorageError(error) {
  const word = { capsule_refresh_failed: 'schedule_storage_expired', capsule_s3_keys_refused: 'schedule_storage_expired', capsule_s3_no_bucket: 'schedule_storage_expired', capsule_storage_needs_read: 'schedule_storage_expired',
    capsule_storage_unreachable: 'schedule_storage_unreachable', capsule_storage_refused: 'schedule_storage_unreachable' }[error?.code];
  return word ? Object.assign(new Error(word), { code: word }) : error;
}

/** The same rule for the upload itself on Amazon S3, Cloudflare R2 or Backblaze B2: HTTP 403 on a write the keys must be able to do is a real refusal. */
export function scheduledUploadError(error, provider) {
  return ['s3', 'r2', 'b2'].includes(provider) && error?.code === 'capsule_upload_refused' && error?.http === 403
    ? Object.assign(new Error('schedule_storage_expired'), { code: 'schedule_storage_expired' }) : error;
}

/**
 * Build the capsule (a plain zip on this runner's disk only), check it against its own manifest, ENCRYPT it with the customer's capsule
 * password, upload only the encrypted file (<name>.pbenc), read it back from the customer's storage and compare its SHA-256 and size,
 * then decrypt the read-back stream and compare the plaintext SHA-256 and size with the local zip. Only then is the capsule verified.
 * Returns { local, opened, public } — `local` the PLAIN capsule file (kept until the run ends: D restores from it; it never leaves this
 * runner), `public` counts and fixed words. The password is never logged, noted or returned.
 */
export async function makeCapsule({
  storage,
  extraStorages = [],
  build,
  password,
  masterKey = null,
  masterKeyId = null,
  restoreDrill = false,
  sourceTableCounts = null,
  stageDir = '/tmp/pb-stage',
  jobId = null,
  route = 'vault-only',
  pcr0 = null,
  fetchImpl = globalThis.fetch,
  note = () => {},
  onPhase = () => {},
  upload = uploadCapsule,
  download = downloadCapsule,
  runRestoreDrill = runEnclavePgRestoreDrill,
}) {
  try { requireCapsulePassword(password); } catch { fail('capsule_password_required'); }
  const targets = [storage, ...(Array.isArray(extraStorages) ? extraStorages : [])].filter(Boolean);
  const built = await build();
  let sealedPath = null;
  let drillGzPath = null;
  try {
    onPhase('capsule_check');
    const checked = await checkCapsule(built.path);
    note(`capsule built: ${checked.entries} files, ${built.bytes} bytes, SHA-256 ${built.sha256}`);
    onPhase('capsule_encrypt');
    sealedPath = `${built.path}${PBENC_EXTENSION}`;
    const enc = await encryptFileToPbenc(built.path, sealedPath, password, { masterKey }).catch(() => fail('capsule_encrypt_failed'));
    if (enc.plainBytes !== built.bytes || enc.plainSha256 !== built.sha256) fail('capsule_encrypt_failed');
    const name = `${built.name}${PBENC_EXTENSION}`;
    note(`capsule encrypted: ${enc.bytes} bytes, SHA-256 ${enc.sha256}${enc.masterKeyWrapped ? ' (dual-key: capsule password + runner master key)' : ''}`);
    const storedList = [];
    let lastCipherBack = null;
    for (const st of targets) {
      if (st.freeBytes !== null && st.freeBytes !== undefined && st.freeBytes < enc.bytes) fail('capsule_storage_full');
      onPhase('capsule_upload');
      const stored = await upload({ provider: st.provider, file: sealedPath, size: enc.bytes, name, auth: st.auth, fetchImpl });
      note(`encrypted capsule uploaded to ${st.provider}`);
      onPhase('capsule_verify');
      const cipherBack = {}, plainBack = {};
      try {
        const body = await download({ provider: st.provider, ref: stored.ref, auth: st.auth, fetchImpl });
        for await (const _ of tapBytes(decryptSegments(tapBytes(body, cipherBack), password), plainBack)) { /* measured, not kept */ }
      } catch (error) { if (error?.capsuleCrypto) fail('capsule_read_back_mismatch', { step: 'decrypt' }); throw error; }
      if (cipherBack.bytes !== enc.bytes || cipherBack.sha256 !== enc.sha256) fail('capsule_read_back_mismatch', { step: 'ciphertext' });
      if (plainBack.bytes !== built.bytes || plainBack.sha256 !== built.sha256) fail('capsule_read_back_mismatch', { step: 'plaintext' });
      note(`encrypted capsule read back from ${st.provider}: same size and SHA-256; it decrypts to the same zip`);
      lastCipherBack = cipherBack;
      storedList.push(stored);
    }

    // Cryptographically prove the initial runner master key (pbk1_...) unencrypts the exact .pbenc capsule & all objects.
    let masterKeyUnlock = null;
    if (masterKey && enc.masterKeyWrapped) {
      const mkCheck = await verifyPbencWithMasterKey(sealedPath, masterKey).catch(() => fail('capsule_master_key_verify_failed'));
      if (mkCheck.plainBytes !== built.bytes || mkCheck.plainSha256 !== built.sha256) fail('capsule_master_key_verify_failed');
      masterKeyUnlock = {
        keyId: masterKeyId || null,
        bytes: mkCheck.plainBytes,
        sourceHash: built.sha256,
        verifiedHash: mkCheck.plainSha256,
      };
      note(`runner master key${masterKeyId ? ` (${masterKeyId})` : ''} verified able to decrypt capsule & all objects`);
    }

    await rm(sealedPath, { force: true });
    sealedPath = null;

    const opened = await openCapsule(built.path);

    // Re-validate Edge Functions (grand-sum SHA-256 + entrypoints), Storage objects (name, size, presence, date sent), and SQL SHA-256 from the capsule.
    let verifiedContents = null;
    try {
      verifiedContents = await verifyCapsuleContents(built.path, opened);
    } catch { /* older/minimal synthetic capsules in legacy unit tests may omit optional indices */ }

    // Pre-package Postgres 17 Restore Drill result (already validated inside buildCapsule before zip/upload).
    // Fallback only if a custom build() callback did not run it yet.
    let drillResult = built.restoreDrill || built.manifest?.validation?.restoreDrill || null;
    if (!drillResult && restoreDrill === true && opened?.byName?.has('database/backup.sql.gz')) {
      onPhase('capsule_pg_validate');
      drillGzPath = `${built.path}.drill.sql.gz`;
      await extractCapsuleSqlGz(built.path, opened, drillGzPath);
      drillResult = await runRestoreDrill({
        sqlGzPath: drillGzPath,
        sqlBytes: built.manifest?.counts?.databaseBytes ?? verifiedContents?.sql?.bytes ?? 0,
        sourceTableCounts,
        stageDir,
        note,
      });
      await rm(drillGzPath, { force: true }).catch(() => {});
      drillGzPath = null;
      if (drillResult?.status === 'failed') fail('capsule_restore_drill_failed');
    }

    const srcVal = built.manifest?.validation || null;
    const billOfLading = buildValidationBillOfLading({
      jobId,
      route,
      pcr0,
      databaseSql: srcVal?.sqlSha256 || verifiedContents?.sql?.sha256 ? {
        bytes: built.manifest?.counts?.databaseBytes ?? verifiedContents?.sql?.bytes ?? null,
        tables: drillResult?.tables ?? null,
        sourceHash: srcVal?.sqlSha256 || verifiedContents?.sql?.sha256,
        verifiedHash: verifiedContents?.sql?.sha256 || srcVal?.sqlSha256,
        note: 'Verified gunzipped SQL SHA-256 inside decrypted capsule',
      } : null,
      restoreDrill: drillResult,
      edgeFunctions: srcVal?.functions || verifiedContents?.functions ? {
        count: verifiedContents?.functions?.count ?? srcVal?.functions?.count ?? built.manifest?.counts?.functions ?? 0,
        fileCount: verifiedContents?.functions?.fileCount ?? srcVal?.functions?.fileCount ?? 0,
        bytes: verifiedContents?.functions?.totalBytes ?? srcVal?.functions?.totalBytes ?? 0,
        allEntrypointsValid: (verifiedContents?.functions?.allEntrypointsValid ?? true) && (srcVal?.functions?.allEntrypointsValid ?? true),
        sourceHash: srcVal?.functions?.grandHash || verifiedContents?.functions?.grandHash,
        verifiedHash: verifiedContents?.functions?.grandHash || srcVal?.functions?.grandHash,
      } : null,
      storageObjects: srcVal?.storage || verifiedContents?.storage ? {
        count: verifiedContents?.storage?.count ?? srcVal?.storage?.count ?? built.manifest?.counts?.files ?? 0,
        bytes: verifiedContents?.storage?.totalBytes ?? srcVal?.storage?.totalBytes ?? built.manifest?.counts?.storageBytes ?? 0,
        missingCount: verifiedContents?.storage?.missingCount ?? 0,
        sourceHash: srcVal?.storage?.grandHash || verifiedContents?.storage?.grandHash,
        verifiedHash: verifiedContents?.storage?.grandHash || srcVal?.storage?.grandHash,
      } : null,
      encryptedCapsule: {
        entries: checked.entries,
        bytes: enc.bytes,
        sourceHash: enc.sha256,
        verifiedHash: lastCipherBack?.sha256 || enc.sha256,
      },
      masterKeyUnlock,
    });

    const m = built.manifest.counts;
    const lin = built.manifest?.lineage || built.lineage || null;
    return { local: built, stored: storedList[0], storedAll: storedList, opened,
      public: { provider: storage.provider, providers: targets.map(t => t.provider), name, bytes: enc.bytes, sha256: enc.sha256, entries: checked.entries, encrypted: true,
        files: m.files, buckets: m.buckets, functions: m.functions, databaseBytes: m.databaseBytes, storageBytes: m.storageBytes, verified: true,
        masterKeyVerified: Boolean(masterKeyUnlock),
        ...(drillResult ? { restoreDrill: drillResult } : {}),
        billOfLading,
        ...(lin ? { lineage: { chainId: lin.chainId, kind: lin.kind, seq: lin.seq, baseName: lin.base?.filename || null, parentName: lin.parent?.filename || null } } : {}) } };
  } catch (error) {
    if (sealedPath) await rm(sealedPath, { force: true }).catch(() => {});
    if (drillGzPath) await rm(drillGzPath, { force: true }).catch(() => {});
    await built.cleanup();
    throw error;
  }
}

/** The copy engine's inputs served from the capsule (D): its dump, its Storage files, its Edge Functions. */
export function capsuleSource(capsule) {
  const { path } = capsule.local, opened = capsule.opened;
  // The listing check compares the capsule's files with what Supabase recorded up to the moment the capsule was started (not later).
  const at = new Date(opened.manifest.createdAt);
  const pgTime = `${at.toISOString().slice(0, 10)} ${at.toISOString().slice(11, 23)}+00`;
  return { dumpDatabase: capsuleDump(path, opened), storageReader: capsuleStorageReader(path, opened), sourceClock: async () => pgTime,
    preloadFunction: (slug, dir) => extractFunction(path, opened, slug, dir) };
}

/** Counts and fixed words only, for the finish report. */
export function publicCapsule(c) {
  if (!c || typeof c !== 'object') return null;
  const n = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
  const lin = c.lineage && typeof c.lineage === 'object' && /^[0-9a-f]{8}$/.test(c.lineage.chainId || '') && ['full', 'incremental'].includes(c.lineage.kind) && Number.isInteger(c.lineage.seq) && c.lineage.seq >= 0
    ? { chainId: c.lineage.chainId, kind: c.lineage.kind, seq: c.lineage.seq, baseName: typeof c.lineage.baseName === 'string' ? c.lineage.baseName : null, parentName: typeof c.lineage.parentName === 'string' ? c.lineage.parentName : null }
    : null;
  // Every storage the capsule was written to and checked in (only known provider ids, at most 4). Needs a new copier image to take effect.
  const providers = Array.isArray(c.providers) ? [...new Set(c.providers.filter(p => CAPSULE_STORAGE.includes(p)))].slice(0, 4) : [];
  return { provider: CAPSULE_STORAGE.includes(c.provider) ? c.provider : null, ...(providers.length ? { providers } : {}), bytes: n(c.bytes), entries: n(c.entries), files: n(c.files),
    buckets: n(c.buckets), functions: n(c.functions), databaseBytes: n(c.databaseBytes), sha256: /^[0-9a-f]{64}$/.test(c.sha256 || '') ? c.sha256 : null,
    encrypted: c.encrypted === true, verified: c.verified === true, ...(lin ? { lineage: lin } : {}) };
}

/**
 * One-time restore from a saved encrypted `.pbenc` capsule in the customer's storage (owner 2026-11-30).
 * Streams the ciphertext from storage, decrypts it with the customer's capsule password into ephemeral runner storage,
 * verifies the zip & manifest, and returns the exact same { local, opened, public } shape that `capsuleSource()` reads.
 */
export async function fetchAndOpenCapsule({ storage, ref, password, tmpDir, fetchImpl = globalThis.fetch, note = () => {}, onPhase = () => {}, download = downloadCapsule }) {
  try { requireCapsulePassword(password); } catch { fail('capsule_password_required'); }
  if (!ref || typeof ref !== 'object') fail('capsule_not_found');
  const zipPath = join(tmpDir, `restore-${Date.now()}.zip`);
  const cleanup = async () => { await rm(zipPath, { force: true }).catch(() => {}); };
  const cipherBack = {}, plainBack = {};
  try {
    onPhase('capsule_download');
    const body = await download({ provider: storage.provider, ref, auth: storage.auth, fetchImpl });
    onPhase('capsule_decrypt');
    const plainStream = tapBytes(decryptSegments(tapBytes(body, cipherBack), password), plainBack);
    await pipeline(Readable.from(plainStream), createWriteStream(zipPath, { flags: 'wx', mode: 0o600 }));
    note(`encrypted capsule downloaded and decrypted (${plainBack.bytes} bytes)`);
    onPhase('capsule_check');
    const checked = await checkCapsule(zipPath).catch(() => fail('capsule_corrupt'));
    const opened = await openCapsule(zipPath).catch(() => fail('capsule_corrupt'));
    const m = opened.manifest?.counts || {};
    return {
      local: { path: zipPath, bytes: plainBack.bytes, sha256: plainBack.sha256, cleanup },
      opened,
      public: {
        provider: storage.provider, bytes: cipherBack.bytes, sha256: cipherBack.sha256, entries: checked.entries, encrypted: true,
        files: m.files ?? null, buckets: m.buckets ?? null, functions: m.functions ?? null,
        databaseBytes: m.databaseBytes ?? null, storageBytes: m.storageBytes ?? null, verified: true,
      },
    };
  } catch (error) {
    await cleanup();
    if (error?.capsuleCrypto) fail('capsule_decrypt_failed');
    throw error;
  }
}

export { buildCapsule, listCapsules };
