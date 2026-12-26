/**
 * Commercial-parity CLI commands for the open-source Portabase npm package (MIT).
 *
 * Exposes the exact same engine modules used by Portabase Cloud directly from the `portabase` CLI:
 *   - `standbyaccount copy`            Direct project-to-project copy (fanout-copy, dump-snapshot db_verify,
 *                                 restore_lock_exhausted fallback, Storage sync, Edge Functions,
 *                                 Project Settings, Webhooks, and native Supabase Vault secrets)
 *   - `standbyaccount open-capsule`    Decrypt & verify a `.pbenc` segmented AES-256-GCM capsule
 *   - `standbyaccount list-capsules`   List saved `.pbenc` capsules across S3, Cloudflare R2, Dropbox, Google Drive
 *   - `standbyaccount restore-capsule` Download, decrypt, and verify a `.pbenc` capsule from S3, R2, Dropbox, or Google Drive
 *   - `standbyaccount copy-vault`      Copy Supabase Vault secrets natively (`vault.decrypted_secrets` -> `vault.create_secret`)
 */
import { createWriteStream, existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { randomUUID } from 'node:crypto';
import { decryptPbencFile } from './capsule-stream-crypto.mjs';
import {
  CAPSULE_PROVIDERS,
  R2_ACCOUNT_RE,
  R2_BUCKET_RE,
  downloadCapsule,
  listCapsules,
} from '../cloud/runner/capsule-upload.mjs';
import {
  checkCapsule,
  extractCapsuleSqlGz,
  openCapsule,
  parseCapsuleFilename,
  verifyCapsuleContents,
} from '../cloud/runner/capsule-build.mjs';
import { runEnclavePgRestoreDrill } from '../cloud/enclave-job/pg-restore-drill.mjs';
import { buildValidationBillOfLading } from '../cloud/enclave-job/validation-receipt.mjs';
import { formatBillOfLadingText } from '../src/lib/bill-of-lading.js';
import { readSourceValue, runFanoutCopy } from '../cloud/runner/fanout-copy.mjs';
import { copyVaultSecrets } from '../cloud/runner/vault-secrets.mjs';
import { copyFunctions, copySecretNames } from '../cloud/runner/edge-functions.mjs';
import { copySecretValues } from '../cloud/runner/secret-values.mjs';
import { copyProjectSettings, prepareWebhooks } from '../cloud/runner/project-settings.mjs';

export const PBENC_ERROR_MESSAGES = Object.freeze({
  capsule_password_required: 'The password must be at least 16 characters.',
  capsule_not_encrypted: 'This file is not a Portabase encrypted capsule (it does not start with the capsule header).',
  capsule_format_unsupported: 'This capsule was made by a newer format version. Upgrade Portabase to open it.',
  capsule_header_invalid: 'The capsule header is damaged.',
  capsule_decrypt_failed: 'Wrong password, or the file is damaged. Nothing was written.',
  capsule_damaged: 'The file is damaged or was changed after it was made. Nothing was written.',
  capsule_truncated: 'The file is incomplete (cut short). Download it again. Nothing was written.',
});

export function normalizeCapsuleProvider(raw) {
  const value = String(raw || '').trim().toLowerCase();
  if (value === 'aws' || value === 'amazon-s3') return 's3';
  if (value === 'cloudflare-r2') return 'r2';
  if (value === 'gdrive' || value === 'drive') return 'google-drive';
  if (CAPSULE_PROVIDERS.includes(value)) return value;
  throw new Error(`Unsupported storage provider "${raw}". Choose one of: s3, r2, dropbox, google-drive.`);
}

/**
 * Build the `auth` object expected by `cloud/runner/capsule-upload.mjs` from CLI flags + env vars.
 * Credentials are read from environment variables (never printed).
 */
export function buildCapsuleProviderAuth(provider, { bucket = '', region = '', prefix = '', accountId = '', folder = '' } = {}, env = process.env) {
  for (const [k, v] of Object.entries(env || {})) {
    if (k.startsWith('STANDBYACCOUNT_') && v !== undefined && v !== '') {
      const legacy = `PORTABASE_${k.slice('STANDBYACCOUNT_'.length)}`;
      if (!env[legacy]) env[legacy] = v;
    }
  }
  const p = normalizeCapsuleProvider(provider);
  if (p === 's3') {
    const b = String(bucket || env.PORTABASE_S3_BUCKET || '').trim();
    const r = String(region || env.AWS_REGION || env.AWS_DEFAULT_REGION || 'us-east-1').trim();
    const accessKeyId = String(env.AWS_ACCESS_KEY_ID || '').trim();
    const secretAccessKey = String(env.AWS_SECRET_ACCESS_KEY || '').trim();
    const sessionToken = String(env.AWS_SESSION_TOKEN || '').trim() || undefined;
    if (!b) throw new Error('S3 requires --bucket <name> (or PORTABASE_S3_BUCKET).');
    if (!accessKeyId || !secretAccessKey) throw new Error('S3 requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment.');
    return { provider: 's3', auth: { bucket: b, region: r, prefix: String(prefix || env.PORTABASE_S3_PREFIX || '').trim(), accessKeyId, secretAccessKey, ...(sessionToken ? { sessionToken } : {}) } };
  }
  if (p === 'r2') {
    const acct = String(accountId || env.PORTABASE_R2_ACCOUNT_ID || env.R2_ACCOUNT_ID || '').trim().toLowerCase();
    const b = String(bucket || env.PORTABASE_R2_BUCKET || env.R2_BUCKET || '').trim();
    const accessKeyId = String(env.PORTABASE_R2_ACCESS_KEY_ID || env.R2_ACCESS_KEY_ID || env.AWS_ACCESS_KEY_ID || '').trim();
    const secretAccessKey = String(env.PORTABASE_R2_SECRET_ACCESS_KEY || env.R2_SECRET_ACCESS_KEY || env.AWS_SECRET_ACCESS_KEY || '').trim();
    if (!R2_ACCOUNT_RE.test(acct)) throw new Error('Cloudflare R2 requires --account-id <32-hex-chars> (or R2_ACCOUNT_ID).');
    if (!R2_BUCKET_RE.test(b)) throw new Error('Cloudflare R2 requires a valid --bucket <name> (or R2_BUCKET).');
    if (!accessKeyId || !secretAccessKey) throw new Error('Cloudflare R2 requires R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) in the environment.');
    return { provider: 'r2', auth: { provider: 'r2', accountId: acct, bucket: b, prefix: String(prefix || env.PORTABASE_R2_PREFIX || '').trim(), accessKeyId, secretAccessKey } };
  }
  if (p === 'dropbox') {
    const accessToken = String(env.DROPBOX_ACCESS_TOKEN || '').trim();
    if (!accessToken) throw new Error('Dropbox requires DROPBOX_ACCESS_TOKEN in the environment.');
    return { provider: 'dropbox', auth: { accessToken, ...(folder ? { folder } : {}) } };
  }
  if (p === 'google-drive') {
    const accessToken = String(env.GOOGLE_DRIVE_ACCESS_TOKEN || '').trim();
    if (!accessToken) throw new Error('Google Drive requires GOOGLE_DRIVE_ACCESS_TOKEN in the environment.');
    return { provider: 'google-drive', auth: { accessToken } };
  }
  throw new Error(`Provider "${p}" is not supported by this command.`);
}

export function readHiddenPassword(prompt = 'Capsule password: ') {
  return new Promise((resolvePromise, reject) => {
    const input = process.stdin;
    if (!input.isTTY) return reject(Object.assign(new Error('No terminal for password prompt: set STANDBYACCOUNT_CAPSULE_PASSWORD.'), { code: 'no_terminal' }));
    process.stderr.write(prompt);
    let value = '';
    input.setRawMode(true);
    input.resume();
    input.setEncoding('utf8');
    const onData = ch => {
      for (const c of ch) {
        if (c === '\u0003') { input.setRawMode(false); process.stderr.write('\n'); process.exit(130); }
        if (c === '\r' || c === '\n') {
          input.setRawMode(false); input.pause(); input.removeListener('data', onData);
          process.stderr.write('\n');
          return resolvePromise(value);
        }
        if (c === '\u007f' || c === '\b') value = value.slice(0, -1);
        else value += c;
      }
    };
    input.on('data', onData);
  });
}

/**
 * `standbyaccount open-capsule <file.zip.pbenc> <out.zip>`
 * Decrypts and verifies a segmented AES-256-GCM `.pbenc` capsule. Never overwrites an existing output file.
 */
export async function runOpenCapsuleCommand({ inPath, outPath, password = '', env = process.env, readPassword = readHiddenPassword, decrypt = decryptPbencFile }) {
  if (!inPath || !outPath) {
    throw new Error('Usage: standbyaccount open-capsule <file.zip.pbenc> <out.zip>\nSet STANDBYACCOUNT_CAPSULE_PASSWORD or enter it at the hidden prompt.');
  }
  const absIn = resolve(inPath);
  const absOut = resolve(outPath);
  if (!existsSync(absIn)) throw new Error(`Capsule file not found: ${inPath}`);
  if (existsSync(absOut)) throw new Error(`Output file already exists (nothing is overwritten): ${outPath}`);
  const secret = password || env.STANDBYACCOUNT_MASTER_KEY || env.STANDBYACCOUNT_CAPSULE_PASSWORD || env.PORTABASE_CAPSULE_PASSWORD || await readPassword('Capsule password or runner master key (pbk1_…): ');
  try {
    const { plainBytes, plainSha256 } = await decrypt(absIn, absOut, secret);
    return { outPath: absOut, plainBytes, plainSha256 };
  } catch (err) {
    throw new Error(PBENC_ERROR_MESSAGES[err?.code] || err?.message || 'Could not open the capsule.');
  }
}

/**
 * `standbyaccount validate-capsule <file.zip|file.zip.pbenc> [--no-restore-drill] [--pg-bin-dir <dir>] [--bill-of-lading <out.json>]`
 * MIT open-source validator: decrypts a `.pbenc` (with capsule password OR runner master key `pbk1_...`) or opens a `.zip`,
 * verifies SQL SHA-256, Edge Functions Grand-Sum SHA-256 (+ entrypoints), Storage Objects (name, physical size, presence,
 * date sent & digest), optionally loads the SQL dump into a local ephemeral Postgres 17 instance (`--restore-drill`, default ON),
 * and produces the Grand Hash Receipt & Validation Bill of Lading.
 */
export async function runValidateCapsuleCommand({
  inPath,
  password = '',
  restoreDrill = true,
  pgBinDir = undefined,
  billOfLadingOut = '',
  env = process.env,
  readPassword = readHiddenPassword,
  decrypt = decryptPbencFile,
  runRestoreDrill = runEnclavePgRestoreDrill,
} = {}) {
  if (!inPath) {
    throw new Error('Usage: standbyaccount validate-capsule <file.zip|file.zip.pbenc> [--no-restore-drill] [--pg-bin-dir <dir>] [--bill-of-lading <out.json>] [--json]');
  }
  const absIn = resolve(inPath);
  if (!existsSync(absIn)) throw new Error(`Capsule file not found: ${inPath}`);

  const workDir = await mkdtemp(join(tmpdir(), 'standbyaccount-validate-'));
  try {
    let zipPath = absIn;
    let encryptedCapsule = null;
    if (absIn.endsWith('.pbenc')) {
      const secret = password || env.STANDBYACCOUNT_MASTER_KEY || env.STANDBYACCOUNT_CAPSULE_PASSWORD || env.PORTABASE_CAPSULE_PASSWORD || await readPassword('Capsule password or runner master key (pbk1_…): ');
      zipPath = join(workDir, 'decrypted.zip');
      const dec = await decrypt(absIn, zipPath, secret);
      encryptedCapsule = {
        entries: null,
        bytes: dec.plainBytes,
        sourceHash: dec.plainSha256,
        verifiedHash: dec.plainSha256,
        note: 'Decrypted .pbenc and verified authenticated plaintext SHA-256',
      };
    }

    const checked = await checkCapsule(zipPath);
    const opened = await openCapsule(zipPath);
    const verified = await verifyCapsuleContents(zipPath, opened);
    const srcVal = opened.manifest?.validation || null;

    let drillResult = null;
    if (restoreDrill === true && opened.byName.has('database/backup.sql.gz')) {
      const gzPath = join(workDir, 'backup.sql.gz');
      await extractCapsuleSqlGz(zipPath, opened, gzPath);
      drillResult = await runRestoreDrill({
        sqlGzPath: gzPath,
        sqlBytes: opened.manifest?.counts?.databaseBytes ?? verified.sql.bytes,
        stageDir: workDir,
        ...(pgBinDir ? { pgBinDir } : {}),
      });
    }

    const billOfLading = buildValidationBillOfLading({
      route: 'cli-validate',
      databaseSql: {
        bytes: verified.sql.bytes,
        tables: drillResult?.tables ?? null,
        sourceHash: srcVal?.sqlSha256 || verified.sql.sha256,
        verifiedHash: verified.sql.sha256,
        note: 'Verified gunzipped SQL SHA-256 inside capsule',
      },
      restoreDrill: drillResult,
      edgeFunctions: {
        count: verified.functions.count,
        fileCount: verified.functions.fileCount,
        bytes: verified.functions.totalBytes,
        allEntrypointsValid: verified.functions.allEntrypointsValid,
        sourceHash: srcVal?.functions?.grandHash || verified.functions.grandHash,
        verifiedHash: verified.functions.grandHash,
      },
      storageObjects: {
        count: verified.storage.count,
        bytes: verified.storage.totalBytes,
        missingCount: verified.storage.missingCount,
        sourceHash: srcVal?.storage?.grandHash || verified.storage.grandHash,
        verifiedHash: verified.storage.grandHash,
      },
      encryptedCapsule: encryptedCapsule ? { ...encryptedCapsule, entries: checked.entries } : null,
    });

    if (billOfLadingOut) {
      const { writeFile } = await import('node:fs/promises');
      const absBol = resolve(billOfLadingOut);
      const text = absBol.endsWith('.txt') ? formatBillOfLadingText(billOfLading) : `${JSON.stringify(billOfLading, null, 2)}\n`;
      await writeFile(absBol, text, 'utf8');
    }

    return {
      ok: billOfLading.equal === true,
      entries: checked.entries,
      billOfLading,
      text: formatBillOfLadingText(billOfLading),
    };
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * `standbyaccount list-capsules --provider s3|r2|dropbox|google-drive [--bucket ...] [--account-id ...]`
 */
export async function runListCapsulesCommand({ provider, bucket, region, prefix, accountId, folder, env = process.env, fetchImpl = globalThis.fetch, listImpl = listCapsules }) {
  const { provider: p, auth } = buildCapsuleProviderAuth(provider, { bucket, region, prefix, accountId, folder }, env);
  const items = await listImpl({ provider: p, auth, fetchImpl });
  return { provider: p, capsules: items };
}

/**
 * `standbyaccount restore-capsule --provider s3|r2|dropbox|google-drive --ref <key-or-id> --out <out.zip>`
 * Downloads a `.pbenc` capsule from customer storage, decrypts & verifies it into `outPath`, and removes the temp ciphertext.
 */
export async function runRestoreCapsuleCommand({
  provider, ref, outPath, bucket, region, prefix, accountId, folder, password = '',
  env = process.env, fetchImpl = globalThis.fetch, readPassword = readHiddenPassword,
  downloadImpl = downloadCapsule, decryptImpl = decryptPbencFile,
}) {
  if (!ref) throw new Error('restore-capsule requires --ref <s3-key-or-provider-file-id>.');
  if (!outPath) throw new Error('restore-capsule requires --out <out.zip>.');
  const absOut = resolve(outPath);
  if (existsSync(absOut)) throw new Error(`Output file already exists (nothing is overwritten): ${outPath}`);

  const { provider: p, auth } = buildCapsuleProviderAuth(provider, { bucket, region, prefix, accountId, folder }, env);
  const secret = password || env.STANDBYACCOUNT_MASTER_KEY || env.STANDBYACCOUNT_CAPSULE_PASSWORD || env.PORTABASE_CAPSULE_PASSWORD || await readPassword('Capsule password or runner master key (pbk1_…): ');
  const refObj = (p === 's3' || p === 'r2') ? { key: ref } : { id: ref };

  const workDir = await mkdtemp(join(tmpdir(), 'portabase-capsule-dl-'));
  const encPath = join(workDir, 'capsule.pbenc');
  try {
    const body = await downloadImpl({ provider: p, ref: refObj, auth, fetchImpl });
    const nodeStream = typeof body?.getReader === 'function' ? Readable.fromWeb(body) : body;
    await pipeline(nodeStream, createWriteStream(encPath, { flags: 'wx', mode: 0o600 }));
    try {
      const { plainBytes, plainSha256 } = await decryptImpl(encPath, absOut, secret);
      const lineage = parseCapsuleFilename(ref);
      return { provider: p, ref, outPath: absOut, plainBytes, plainSha256, ...(lineage ? { lineage } : {}) };
    } catch (err) {
      throw new Error(PBENC_ERROR_MESSAGES[err?.code] || err?.message || 'Could not decrypt downloaded capsule.');
    }
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * `standbyaccount copy` — Direct project-to-project copy using the exact commercial engine:
 * `runFanoutCopy` (streaming or archive, dump-snapshot `db_verify` row counts, `restore_lock_exhausted` fallback,
 * Storage sync, pgmq, routine fixup, triggers/policies/cron/migrations) + Webhooks + Supabase Vault secrets +
 * Edge Functions (+ optional secret values) + Project Settings.
 */
export async function runDirectCopyCommand(opts = {}, deps = {}) {
  const env = opts.env || process.env;
  for (const [k, v] of Object.entries(env || {})) {
    if (k.startsWith('STANDBYACCOUNT_') && v !== undefined && v !== '') {
      const legacy = `PORTABASE_${k.slice('STANDBYACCOUNT_'.length)}`;
      if (!env[legacy]) env[legacy] = v;
    }
  }
  const sourceRef = String(opts.sourceRef || env.PORTABASE_PROJECT_REF || '').trim();
  const targetRef = String(opts.targetRef || env.PORTABASE_TARGET_PROJECT_REF || '').trim();
  const confirmTarget = String(opts.confirmTarget || '').trim();
  if (!sourceRef) throw new Error('copy requires source project ref (--source <ref> or PORTABASE_PROJECT_REF).');
  if (!targetRef) throw new Error('copy requires destination project ref (--target <ref> or PORTABASE_TARGET_PROJECT_REF).');
  if (sourceRef === targetRef) throw new Error('Refusing to copy a project onto itself: source and destination project IDs must differ.');
  if (confirmTarget !== targetRef) throw new Error(`copy writes to the destination project and requires --confirm-target ${targetRef}.`);

  const sourceDbUrl = String(opts.sourceDbUrl || env.SUPABASE_DB_URL || '').trim();
  const targetDbUrl = String(opts.targetDbUrl || env.PORTABASE_TARGET_DB_URL || '').trim();
  if (!sourceDbUrl || !targetDbUrl) {
    throw new Error('copy requires source and target database URLs (provide SUPABASE_ACCESS_TOKEN + PORTABASE_TARGET_ACCESS_TOKEN or explicit SUPABASE_DB_URL + PORTABASE_TARGET_DB_URL).');
  }

  const sourceStorageUrl = String(opts.sourceStorageUrl || env.SUPABASE_URL || `https://${sourceRef}.supabase.co`).trim();
  const targetStorageUrl = String(opts.targetStorageUrl || env.PORTABASE_TARGET_URL || `https://${targetRef}.supabase.co`).trim();
  const sourceStorageKey = String(opts.sourceStorageKey || env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  const targetStorageKey = String(opts.targetStorageKey || env.PORTABASE_TARGET_SERVICE_ROLE_KEY || '').trim();
  const sourceToken = String(opts.sourceToken || env.SUPABASE_ACCESS_TOKEN || '').trim();
  const targetToken = String(opts.targetToken || env.PORTABASE_TARGET_ACCESS_TOKEN || sourceToken).trim();

  const stageDir = resolve(opts.stageDir || join(tmpdir(), 'portabase-copy-stage'));
  const cleanTarget = opts.replaceTarget === true || opts.cleanTarget === true;
  const streaming = opts.archive !== true;
  const fanout = deps.runFanoutCopy || runFanoutCopy;
  const log = opts.log || (line => console.log(line));

  // 1. Auto-enable Database Webhooks on target if source uses supabase_functions.http_request()
  let webhooks = null;
  if (opts.noWebhooks !== true && targetToken) {
    const enableWebhooks = deps.prepareWebhooks || prepareWebhooks;
    const readVal = deps.readSourceValue || readSourceValue;
    try {
      webhooks = await enableWebhooks({
        sourceValue: sql => readVal(sourceDbUrl, sql),
        targetValue: sql => readVal(targetDbUrl, sql),
        token: targetToken,
        ref: targetRef,
        fetchImpl: deps.fetchImpl,
      });
    } catch {
      webhooks = { status: 'skipped' };
    }
  }

  // 2. Database + Storage + pgmq + extras + dump-snapshot db_verify + routine_fixup
  const copyResult = await fanout({
    stageDir,
    streaming,
    cleanTarget,
    ...(cleanTarget ? { confirmCleanTarget: targetRef } : {}),
    onlyChanged: opts.onlyChanged === true,
    dumpMode: opts.dumpMode || 'full',
    excludeTables: opts.excludeTables || [],
    excludeTableData: opts.excludeTableData || [],
    excludeBuckets: opts.excludeBuckets || [],
    excludeObjects: opts.excludeObjects || [],
    source: { ref: sourceRef, dbUrl: sourceDbUrl, storageUrl: sourceStorageUrl, storageKey: sourceStorageKey },
    target: { ref: targetRef, dbUrl: targetDbUrl, storageUrl: targetStorageUrl, storageKey: targetStorageKey },
  }, {
    onPhase: phase => log(`[copy] phase: ${phase}`),
    ...(deps.fanoutDeps || {}),
  });

  // 3. Native Supabase Vault secret transfer (vault.decrypted_secrets -> vault.create_secret)
  let vault = { ok: true, available: false, total: 0, copied: 0, skipped: 0 };
  if (opts.noVault !== true) {
    const copyVault = deps.copyVaultSecrets || copyVaultSecrets;
    vault = await copyVault({ sourceDbUrl, targetDbUrl });
    log(`[copy] vault secrets: ${vault.available ? `${vault.copied}/${vault.total} copied` : 'not present'}`);
  }

  // 4. Edge Functions + secret names (+ optional secret values)
  let functions = null;
  let secrets = null;
  let secretValues = null;
  if (opts.noFunctions !== true && sourceToken && targetToken) {
    const copyFn = deps.copyFunctions || copyFunctions;
    const copySec = deps.copySecretNames || copySecretNames;
    const fnWorkDir = join(stageDir, `fn-${randomUUID()}`);
    functions = await copyFn({ source: { token: sourceToken, ref: sourceRef }, target: { token: targetToken, ref: targetRef }, workDir: fnWorkDir });
    secrets = await copySec({ source: { token: sourceToken, ref: sourceRef }, target: { token: targetToken, ref: targetRef } });
    if (opts.copySecretValues === true) {
      const copyVals = deps.copySecretValues || copySecretValues;
      const svWorkDir = join(stageDir, `sv-${randomUUID()}`);
      secretValues = await copyVals({ source: { token: sourceToken, ref: sourceRef }, target: { token: targetToken, ref: targetRef }, created: secrets?.created || [], workDir: svWorkDir });
    }
  }

  // 5. Project Settings (Auth, Data API, Postgres, Pooler, SSL, Storage, Realtime, Network)
  let settings = null;
  if (opts.noSettings !== true && sourceToken && targetToken) {
    const copySet = deps.copyProjectSettings || copyProjectSettings;
    settings = await copySet({ source: { token: sourceToken, ref: sourceRef }, target: { token: targetToken, ref: targetRef } });
  }

  return {
    outcome: copyResult?.result?.verification?.outcome || 'unknown',
    verification: copyResult?.result?.verification || null,
    timings: copyResult?.timings || {},
    webhooks,
    vault,
    functions,
    secrets,
    secretValues,
    settings,
  };
}
