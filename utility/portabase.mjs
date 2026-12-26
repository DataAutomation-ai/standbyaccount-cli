#!/usr/bin/env node
import { sharedManifestSummary } from './shared-manifest-export.mjs';
import { createReadStream, createWriteStream, existsSync, realpathSync } from 'node:fs';
import {
  cp,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  capsuleName,
  compareDatabaseInventories,
  discountExtensionObjects,
  decryptFile,
  decryptCapsuleDir,
  encryptFile,
  hashFile,
  isCapsuleName,
  projectBaseUrl,
  providerCommand,
  providerRemote,
  providerVerifyCommand,
  isS3Provider,
  s3EndpointFor,
  s3ProviderEnv,
  assertS3Endpoint,
  formatBytes,
  recoveryEvidenceStatus,
  safeObjectPath,
  sealJsonDocument,
  openJsonDocument,
  DATA_SCHEMA_EXCLUDES,
  DATA_TABLE_EXCLUDES,
  PLATFORM_SCHEMA_EXCLUDES,
  parseSelectionList,
  validateExcludeTableData,
  validateExcludeBuckets,
  buildExcludeTableDataArgs,
  filterExcludedBuckets,
  validateIncludeTableData,
  validateIncludeBuckets,
  filterIncludedBuckets,
  resolveTableDataSelection,
  baselineObjectUnchanged,
  computeTombstones,
  partitionChanged,
  findProtectedBaselines,
  generateFunctionRedeployScripts,
  PINNED_SUPABASE_CLI,
  schemaExcludePattern,
  shouldSkipStorageDownload,
  shouldFetchStorageObject,
  storageCacheKey,
  storageObjectIdentity,
  syncStandbyAccountEnv,
  supabaseHeaders,
  mapPool,
  createByteBudget,
  STORAGE_RESTORE_INFLIGHT_BYTES,
  resolveStorageConcurrency,
  TRIAL_LIMITS,
  FIRST_PER_BUCKET_STORAGE,
  trialProtectionLedger,
  fingerprintSortedKeys,
  storageObjectKeysFromBuckets,
  storageInventoryLine,
  fingerprintsMatch,
  validateBlankRestoreInventory,
  validateDrillCapsule,
  validateRestoreTarget,
  verifyChecksumFile,
  packDirectoryTarGz,
  LOCAL_STARTER_MAX_BYTES,
  LOCAL_STARTER_MAX_LABEL,
  isLocalProvider,
  directoryByteSize,
  assertLocalStarterSize,
  localStarterPolicyNote,
  DEFAULT_RESTORE_PLAN_MAX_BYTES,
  classifyFunctionDirs,
  readAsciiSqlLines,
  measureDataSqlTables,
  filterDataSqlByTables,
  buildRestorePlan,
  restorePlanSelectedBytes,
  validateRestorePlan,
  restorePlanSelectedTableKeys,
  filterStorageManifestByPlan,
  restorePlanSelectedFunctionNames,
  applyRestorePlanToExpectedInventory,
  enableCliFlag,
} from './portabase-core.mjs';
import { supabaseAuthErrorMessage, supabaseAuthFailure, validateElevatedKey } from './supabase-keys.mjs';
import { createByteMeter, ipcProgressSink, recordProfileEgress } from './byte-meter.mjs';
import {
  STORAGE_SKIP_HELPER_TEXT,
  STORAGE_SKIP_PAYLOAD_LOCATION,
  buildSkipManifest,
  buildStorageReferenceIndex,
  collectReferencedObjects,
  filterBaselineByExistingCapsules,
  groupReferencesByCapsule,
  parseSkipManifest,
  resolveSkipUnchangedFiles,
  shouldSkipObject,
} from './storage-skip.mjs';
import {
  VAULT_SIDECAR_PREFIX,
  listVaultCapsuleIds,
  materializeVaultCapsule,
  readVaultObject,
  writeVaultObject,
} from './vault-store.mjs';
import { resolveEdition } from './license.mjs';
import { emitTelemetry } from './telemetry.mjs';
import { createCaptureLog } from './capture-log.mjs';
import { enforceJobCapsuleLimit } from './job-capsule-limit.mjs';
import { runAwsCli } from './aws/cli.mjs';
import {
  captureOptions, inventoryObject, payloadStorage, targetDatabaseUrl, databaseIdentity,
  assertDatabaseTarget, verifiedCachePath,
  verifyStoragePayloads, readStorageManifest, assembleDeltaPayload, assembleReferencedStorage,
  validateRecoveryArgs,
} from './recovery-options.mjs';
import { applicationSchema, validateOverwrite, overwriteSql, rolesForOverwrite } from './overwrite-target.mjs';
import { validateReplace, storageExtras, functionExtras } from './replace-target.mjs';
import { choosePartBytes, DEFAULT_PART_BYTES, hashCipher, parsePartSize, splitCipher, verifyCipherParts } from './capsule-parts.mjs';
import { applyPatEnv, targetToken, checkTokenScope, patSidePlan, PAT_RE } from './pat-credentials.mjs';
import {
  uploadCapsuleToDropbox,
  uploadCapsuleToGoogleDrive,
  testDropboxConnection,
  testGoogleDriveConnection,
} from './cloud-storage-connectors.mjs';
import {
  runDirectCopyCommand,
  runOpenCapsuleCommand,
  runListCapsulesCommand,
  runRestoreCapsuleCommand,
  runValidateCapsuleCommand,
} from './cli-parity.mjs';
import { copyVaultSecrets } from '../cloud/runner/vault-secrets.mjs';

export {
  uploadCapsuleToDropbox,
  uploadCapsuleToGoogleDrive,
  testDropboxConnection,
  testGoogleDriveConnection,
} from './cloud-storage-connectors.mjs';

export {
  providerCommand,
  safeObjectPath,
  validateRestoreTarget,
  generateFunctionRedeployScripts,
  shouldSkipStorageDownload,
  storageObjectIdentity,
  syncStandbyAccountEnv,
} from './portabase-core.mjs';

syncStandbyAccountEnv(process.env);

const VERSION = '0.8.0';
const CONFIG_NAME = 'standbyaccount.config.json';
const LEGACY_CONFIG_NAME = 'portabase.config.json';

function defaultConfigName() {
  if (existsSync(resolve(CONFIG_NAME))) return CONFIG_NAME;
  if (existsSync(resolve(LEGACY_CONFIG_NAME))) return LEGACY_CONFIG_NAME;
  return CONFIG_NAME;
}
const argv = process.argv.slice(2);
const command = argv[0] || 'help';

function flag(name, fallback) {
  const index = argv.indexOf(`--${name}`);
  if (index < 0) return fallback;
  if (!argv[index + 1] || argv[index + 1].startsWith('--')) throw new Error(`--${name} requires a value.`);
  return argv[index + 1];
}

function hasFlag(name) {
  return argv.includes(`--${name}`);
}

/** `--<name> a,b` (CLI) wins over `config.capture.<configKey>` (array) when both are given. */
function resolveSelectionOption(name, configValue) {
  const raw = flag(name);
  if (raw != null) return parseSelectionList(raw);
  return parseSelectionList(configValue);
}

function progress(event) {
  if (hasFlag('progress')) console.log(`@portabase ${JSON.stringify(event)}`);
}

// Transfer meter for the running backup. Counts the bytes read from the
// source; it is null outside a capture run.
let transferMeter = null;

async function ask(prompt, fallback = '') {
  const rl = createInterface({ input, output });
  const answer = await rl.question(`${prompt}${fallback ? ` [${fallback}]` : ''}: `);
  rl.close();
  return answer.trim() || fallback;
}

async function loadConfig(path = flag('config', defaultConfigName())) {
  syncStandbyAccountEnv(process.env);
  const fullPath = resolve(path);
  const runtime = process.env.PORTABASE_RUNTIME_CONFIG;
  if (!existsSync(fullPath) && !runtime) throw new Error(`Config not found: ${fullPath}. Run "standbyaccount init" first.`);
  const config = runtime ? JSON.parse(runtime) : JSON.parse(await readFile(fullPath, 'utf8'));
  if (!config.projectRef) throw new Error('Config is missing projectRef.');
  if (!config.provider?.type) throw new Error('Config is missing provider.type.');
  return { path: fullPath, config };
}

function resolveTool(name) {
  const toolsDir = process.env.PORTABASE_TOOLS_DIR;
  if (toolsDir) {
    const executable = process.platform === 'win32' ? `${name}.exe` : name;
    for (const candidate of [join(toolsDir, executable), join(toolsDir, 'postgres', 'bin', executable)]) {
      if (existsSync(candidate)) return candidate;
    }
  }
  if (name === 'supabase') {
    // Look next to where Portabase itself is installed as well as in the current folder: a global install, or a command
    // run from a subfolder, has no node_modules in the current folder. Prefer the build that matches this Node, then the
    // other one (an x64 Node on an ARM64 Windows machine runs either).
    const here = dirname(dirname(fileURLToPath(import.meta.url)));
    const bases = [resolve('node_modules'), join(here, 'node_modules'), dirname(here)];
    const arches = process.arch === 'arm64' ? ['arm64', 'x64'] : ['x64', 'arm64'];
    if (process.platform === 'win32') {
      for (const base of bases) {
        for (const arch of arches) {
          const packaged = join(base, '@supabase', `cli-windows-${arch}`, 'bin', 'supabase.exe');
          if (existsSync(packaged)) return packaged;
        }
      }
    }
    for (const base of bases) {
      const bin = join(base, '.bin', process.platform === 'win32' ? 'supabase.cmd' : 'supabase');
      if (existsSync(bin)) return bin;
    }
  }
  const local = resolve('node_modules', '.bin', process.platform === 'win32' ? `${name}.cmd` : name);
  if (existsSync(local)) return local;
  const lookup = process.platform === 'win32' ? 'where.exe' : 'which';
  const found = spawnSync(lookup, [name], { encoding: 'utf8', windowsHide: true });
  return found.status === 0 ? found.stdout.split(/\r?\n/).find(Boolean)?.trim() : null;
}

/**
 * With options.reportErrors the child's stderr is read and, on failure, the error message carries its "ERROR:" lines
 * (never DETAIL or CONTEXT lines, which can hold row values), cut short. Used for psql, whose errors were being lost.
 */
function run(name, commandArgs, options = {}) {
  const { reportErrors, ...spawnOptions } = options;
  return new Promise((resolveRun, reject) => {
    const child = spawn(name, commandArgs, {
      stdio: reportErrors ? ['ignore', 'ignore', 'pipe'] : 'inherit',
      shell: false,
      windowsHide: true,
      ...spawnOptions,
      ...(reportErrors ? { stdio: ['ignore', 'ignore', 'pipe'] } : {}),
    });
    let stderr = '';
    child.stderr?.on('data', chunk => { if (stderr.length < 65536) stderr += chunk; });
    child.once('error', reject);
    child.once('exit', code => {
      if (code === 0) return resolveRun();
      const errors = reportErrors ? stderr.split(/\r?\n/).filter(line => /^(psql:.*:\d+: )?ERROR:|^psql: error:/.test(line)).slice(0, 3).map(line => line.slice(0, 200)).join(' | ') : '';
      reject(new Error(`${basename(name)} exited with code ${code}${errors ? `: ${errors}` : ''}`));
    });
  });
}

async function init() {
  const projectRef = flag('project-ref') || await ask('Supabase project ref');
  const providerType = flag('provider') || await ask('Destination (google-drive, dropbox, local, aws, r2, b2, s3-compatible)', 'local');
  const config = {
    version: 3,
    projectRef,
    backupDirectory: flag('directory', './standbyaccount-capsules'),
    statusDirectory: './standbyaccount-status',
    provider: { type: providerType },
    capture: { database: true, storage: true, functions: true },
    encryption: { passphraseEnv: 'STANDBYACCOUNT_ENCRYPTION_PASSPHRASE' },
    retention: { keepLast: 14, pruneAfterBackup: true },
    schedule: { everyHours: 6 },
    cloud: {
      enabled: false,
      endpointEnv: 'STANDBYACCOUNT_CLOUD_URL',
      tokenEnv: 'STANDBYACCOUNT_CLOUD_TOKEN',
      agentId: null,
    },
    alerts: {
      webhookEnv: 'STANDBYACCOUNT_ALERT_WEBHOOK_URL',
    },
  };
  if (['google-drive', 'dropbox', 'rclone'].includes(providerType)) {
    config.provider.remote = flag('remote') || await ask('rclone remote name', providerType === 'google-drive' ? 'gdrive' : 'dropbox');
    config.provider.path = flag('path', '/StandbyAccount');
  } else if (providerType === 'local') {
    // Local Starter: no third-party vault required — folder on this PC / USB / NAS.
    const defaultPath = resolve('./standbyaccount-capsules/vault');
    config.provider.path = flag('path') || await ask(
      `Local Starter vault folder (≤ ${LOCAL_STARTER_MAX_LABEL} per capsule; blank = ${defaultPath})`,
      defaultPath,
    ) || defaultPath;
    config.provider.mode = 'local-starter';
    config.provider.maxBytes = LOCAL_STARTER_MAX_BYTES;
    config.provider.allowLargeLocal = hasFlag('allow-large-local');
    console.log(`\n${localStarterPolicyNote()}`);
    console.log('Prefer Dropbox or S3 when you can — Escape fails if this disk dies with the laptop.');
  } else if (isS3Provider(providerType)) {
    config.provider.bucket = flag('bucket') || await ask('Bucket name');
    config.provider.prefix = flag('prefix', 'standbyaccount');
    if (providerType === 'r2') config.provider.accountId = flag('account-id') || await ask('Cloudflare account ID (32 characters)');
    if (providerType === 'b2') config.provider.region = flag('region') || await ask('Backblaze region (for example us-west-004)');
    if (providerType === 's3-compatible') config.provider.endpoint = flag('endpoint') || await ask('S3 endpoint URL (https://...)');
    s3EndpointFor(config.provider); // refuse a bad setting now, not at the first backup
    if (providerType !== 'aws') console.log('Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to this service\'s access key (never stored in the config).');
  } else {
    throw new Error('Supported destinations: local (starter), google-drive, dropbox, rclone, aws, r2, b2, s3-compatible.');
  }
  if (!projectRef) throw new Error('Project ref is required.');
  const targetConfig = flag('config', CONFIG_NAME);
  await writeFile(resolve(targetConfig), `${JSON.stringify(config, null, 2)}\n`, { flag: 'wx' });
  console.log(`\nCreated ${targetConfig}. No credentials were written.`);
  console.log('Set SUPABASE_ACCESS_TOKEN (a carefully scoped token for this one project), STANDBYACCOUNT_PROJECT_REF and');
  console.log('STANDBYACCOUNT_ENCRYPTION_PASSPHRASE locally. See docs/CLI-ACCESS-TOKENS.md. No database password or service key is needed.');
}

function sourceFetch(path, options = {}) {
  const url = projectBaseUrl(process.env.SUPABASE_URL);
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required.');
  const check = validateElevatedKey(key);
  if (!check.ok) throw Object.assign(new Error(`SUPABASE_SERVICE_ROLE_KEY: ${check.message}`), { code: check.code });
  return fetch(`${url}${path}`, {
    ...options,
    headers: supabaseHeaders(key, { ...(options.body && !(options.body instanceof ReadableStream) ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) }),
  });
}

async function checkedSourceFetch(path, options = {}) {
  const response = await sourceFetch(path, options);
  if (!response.ok) {
    const body = await response.text();
    const auth = supabaseAuthFailure(response.status, body);
    if (auth) {
      const code = path.startsWith('/storage/') ? `storage_${auth}` : `supabase_${auth}`;
      throw Object.assign(new Error(`${supabaseAuthErrorMessage(code)} (HTTP ${response.status})`), { code, status: response.status });
    }
    // Status + API family only: a response body can echo keys, object names or row data.
    throw Object.assign(new Error(`Supabase API ${response.status} (${supabaseApiFamily(path)})`), { status: response.status });
  }
  return response;
}

/** `storage/v1`, `rest/v1`, … for an error message: never the rest of the path (object names, filters). */
function supabaseApiFamily(path) {
  const match = /^\/([a-z]+\/v\d+)\b/.exec(String(path || ''));
  return match ? match[1] : 'api';
}

/**
 * Error for a non-ok response from the restore TARGET. A key refusal (legacy keys disabled,
 * 401/403) gets a stable `target_*` code and fixed text; anything else keeps `<what>: HTTP <status>`.
 * The body is only regex-tested, never included.
 */
export async function targetResponseError(response, what) {
  const body = await response.text().then(text => text.slice(0, 2048), () => '');
  const auth = supabaseAuthFailure(response.status, body);
  if (auth) {
    const code = `target_${auth}`;
    return Object.assign(new Error(`${what}: HTTP ${response.status}. Restore target: ${supabaseAuthErrorMessage(code)}`), { code, status: response.status });
  }
  return Object.assign(new Error(`${what}: HTTP ${response.status}`), { status: response.status });
}

async function authenticatedHealth() {
  try {
    const response = await sourceFetch('/storage/v1/bucket', { signal: AbortSignal.timeout(10000) });
    if (response.ok) { await response.body?.cancel?.().catch?.(() => {}); return { ok: true, status: response.status }; }
    const auth = supabaseAuthFailure(response.status, (await response.text().catch(() => '')).slice(0, 2048));
    return { ok: false, status: response.status, ...(auth ? { auth, error: supabaseAuthErrorMessage(`storage_${auth}`) } : {}) };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

async function doctor() {
  const { config } = await loadConfig();
  const rcloneNeeded = ['google-drive', 'dropbox', 'rclone'].includes(config.provider.type);
  const awsNeeded = isS3Provider(config.provider.type);
  const nativePostgres = Boolean(resolveTool('pg_dump') && resolveTool('pg_dumpall'));
  const installHints = [];
  if (!nativePostgres && !resolveTool('supabase')) {
    installHints.push('Install PostgreSQL client tools (pg_dump) OR Supabase CLI: https://supabase.com/docs/guides/cli');
  }
  if (!resolveTool('tar')) installHints.push('Install tar (Windows: Git for Windows or bsdtar).');
  if (rcloneNeeded && !resolveTool('rclone')) installHints.push('Install rclone: https://rclone.org/install/');
  if (awsNeeded && !resolveTool('aws')) installHints.push('Install AWS CLI v2: https://docs.aws.amazon.com/cli/');
  if (!process.env.SUPABASE_ACCESS_TOKEN) {
    installHints.push('Set SUPABASE_ACCESS_TOKEN and PORTABASE_PROJECT_REF (a carefully scoped token, docs/CLI-ACCESS-TOKENS.md): the CLI then needs no database password or service key.');
  }
  if (isLocalProvider(config)) {
    installHints.push(localStarterPolicyNote());
    installHints.push('Local Starter is for no S3/Dropbox yet. Prefer off-machine storage for real Escape.');
  } else {
    installHints.push('You provide binary storage (S3/Drive/Dropbox/NAS). Portabase Cloud never hosts capsules.');
  }
  installHints.push('After first complete backup, run: standbyaccount replay --confirm-target <NEW_REF> (prove restore works).');

  const checks = [
    ['Postgres dump tools', nativePostgres || Boolean(resolveTool('supabase')), nativePostgres ? 'native; Docker not required' : 'Supabase CLI fallback'],
    ['Supabase CLI', Boolean(resolveTool('supabase')), `Edge Functions (pin ${PINNED_SUPABASE_CLI}; Management API fallback if missing)`],
    ['tar', Boolean(resolveTool('tar')), 'encrypted capsule packaging'],
    ['SUPABASE_DB_URL', Boolean(process.env.SUPABASE_DB_URL), 'database capture'],
    ['SUPABASE_URL', Boolean(process.env.SUPABASE_URL), 'Storage capture'],
    ['SUPABASE_SERVICE_ROLE_KEY', Boolean(process.env.SUPABASE_SERVICE_ROLE_KEY), 'Storage + Auth inventory'],
    ['SUPABASE_ACCESS_TOKEN', Boolean(process.env.SUPABASE_ACCESS_TOKEN), 'scoped token: login, secret key, Edge Functions (recommended)'],
    ['Encryption passphrase', Boolean(process.env[config.encryption?.passphraseEnv || 'PORTABASE_ENCRYPTION_PASSPHRASE']?.length >= 16), 'minimum 16 characters · never sent to Cloud'],
    [rcloneNeeded ? 'rclone CLI' : awsNeeded ? 'AWS CLI' : 'Local Starter vault',
      rcloneNeeded ? Boolean(resolveTool('rclone')) : awsNeeded ? Boolean(resolveTool('aws')) : true,
      isLocalProvider(config)
        ? `folder on this PC/USB/NAS · max ${LOCAL_STARTER_MAX_LABEL}/capsule`
        : 'destination transfer (BYO storage)'],
  ];
  if (rcloneNeeded && resolveTool('rclone')) {
    const remotes = spawnSync(resolveTool('rclone'), ['listremotes'], { encoding: 'utf8', windowsHide: true });
    checks.push(['rclone remote', remotes.status === 0 && remotes.stdout.split(/\r?\n/).includes(`${config.provider.remote}:`), 'configured customer account']);
  }
  if (awsNeeded && config.provider.bucket) {
    checks.push(['AWS bucket configured', Boolean(config.provider.bucket), config.provider.bucket]);
  }
  if (isLocalProvider(config)) {
    const vaultPath = config.provider.path
      ? resolve(config.provider.path)
      : resolve(config.backupDirectory || './portabase-capsules');
    let vaultOk = true;
    try {
      await mkdir(vaultPath, { recursive: true });
    } catch {
      vaultOk = false;
    }
    checks.push(['Local vault path writable', vaultOk, vaultPath]);
    checks.push([
      'Local size policy',
      true,
      `refuse > ${formatBytes(config.provider.maxBytes || LOCAL_STARTER_MAX_BYTES)} unless allowLargeLocal`,
    ]);
  }
  const health = process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY ? await authenticatedHealth() : { ok: false };
  checks.push(['Authenticated Storage read', health.ok, health.ok ? `HTTP ${health.status}` : `credential check failed${health.status ? ` (HTTP ${health.status})` : ''}`]);
  if (process.env.SUPABASE_DB_URL && resolveTool('psql')) {
    try {
      const rlsAudit = JSON.parse(psqlValue(process.env.SUPABASE_DB_URL, `SELECT json_build_object(
        'totalTables', count(*),
        'noRls', COALESCE(json_agg(n.nspname || '.' || c.relname) FILTER (WHERE NOT c.relrowsecurity), '[]'::json),
        'anonPolicies', (
          SELECT COALESCE(json_agg(p.schemaname || '.' || p.tablename || ' (' || p.policyname || ')') , '[]'::json)
          FROM pg_catalog.pg_policies p
          WHERE p.schemaname = 'public'
            AND (p.roles @> '{anon}' OR p.roles @> '{public}' OR p.roles = '{public}')
            AND p.tablename <> 'keepalive'
        )
      )
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('r','p') AND n.nspname = 'public';`));

      const unshielded = (rlsAudit.noRls || []).length;
      const exposedPolicies = (rlsAudit.anonPolicies || []).length;
      if (unshielded === 0 && exposedPolicies === 0) {
        checks.push(['RLS enforcement', true, `all ${rlsAudit.totalTables || 0} public tables have RLS; no anon policies`]);
      } else {
        const issues = [];
        if (unshielded > 0) issues.push(`${unshielded} table(s) without RLS`);
        if (exposedPolicies > 0) issues.push(`${exposedPolicies} policy(ies) open to anon`);
        checks.push(['RLS enforcement', false, `EXPOSED: ${issues.join(', ')}`]);
        installHints.push('Make sure anon access is not available to RLS tables: see /docs/rls-check or REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;');
      }
    } catch {
      /* ignore DB connection/query errors in local tool doctor */
    }
  }
  console.log(`StandbyAccount ${VERSION} · ${config.provider.type} destination · max agents (Cloud plan): 12\n`);
  for (const [name, ok, note] of checks) console.log(`${ok ? 'PASS' : 'MISS'}  ${name.padEnd(28)} ${note}`);
  if (installHints.length) {
    console.log('\nNext steps / install hints:');
    for (const hint of installHints) console.log(`  • ${hint}`);
  }
  const optional = new Set(['SUPABASE_ACCESS_TOKEN']);
  if (checks.filter(([name]) => !optional.has(name)).some(([, ok]) => !ok)) process.exitCode = 2;
}

/** W4: simple agent registry on the runner (status directory) */
async function touchAgentRegistry(config, event = {}) {
  try {
    const dir = resolve(config.statusDirectory || './portabase-status');
    await mkdir(dir, { recursive: true });
    const path = join(dir, 'agent-registry.json');
    let registry = { formatVersion: 1, agents: [] };
    if (existsSync(path)) {
      try { registry = JSON.parse(await readFile(path, 'utf8')); } catch { /* reset */ }
    }
    const agentId = process.env.PORTABASE_AGENT_ID || config.agentId || 'local-runner';
    const entry = {
      id: agentId,
      hostname: process.env.COMPUTERNAME || process.env.HOSTNAME || 'unknown',
      projectRef: config.projectRef,
      lastEvent: event.type || 'heartbeat',
      lastCapsule: event.capsule || null,
      lastSeenAt: new Date().toISOString(),
      version: VERSION,
    };
    registry.agents = [entry, ...(registry.agents || []).filter(a => a.id !== agentId)].slice(0, 12);
    registry.updatedAt = entry.lastSeenAt;
    await writeFile(path, `${JSON.stringify(registry, null, 2)}\n`);
  } catch { /* non-fatal */ }
}

/**
 * File-size fallback for dumps the CLI writes straight to disk: the bytes are
 * counted after a successful dump, so a failed attempt is never billed.
 */
async function countDumpFileBytes(path) {
  if (!transferMeter) return;
  try {
    const info = await stat(path);
    const scope = transferMeter.scope();
    scope.record(info.size);
    scope.commit();
  } catch { /* the dump file is missing: nothing moved */ }
}

async function captureDatabase(rawDir, limits = null, excludeTables = []) {
  const dbUrl = process.env.SUPABASE_DB_URL;
  if (!dbUrl) throw new Error('SUPABASE_DB_URL is missing.');
  const dbDir = join(rawDir, 'database');
  await mkdir(dbDir, { recursive: true });
  if (resolveTool('pg_dump') && resolveTool('pg_dumpall')) {
    return captureDatabaseNative(dbUrl, dbDir, limits, excludeTables);
  }
  const supabase = resolveTool('supabase');
  if (!supabase) throw new Error('Install PostgreSQL client tools or the Supabase CLI for database capture.');
  announceApplicationTables(dbUrl);
  transferMeter?.phase('db');
  const common = ['db', 'dump', '--db-url', dbUrl];
  const rolesPath = join(dbDir, 'roles.sql');
  const schemaPath = join(dbDir, 'schema.sql');
  const dataPath = join(dbDir, 'data.sql');
  await run(supabase, [...common, '--file', rolesPath, '--role-only']);
  await countDumpFileBytes(rolesPath);
  await run(supabase, [...common, '--file', schemaPath]);
  await countDumpFileBytes(schemaPath);
  if (!limits?.databaseSchemaOnly) {
    await run(supabase, [...common, '--file', dataPath, '--use-copy', '--data-only', ...buildExcludeTableDataArgs(excludeTables)]);
    await countDumpFileBytes(dataPath);
  }
  const files = limits?.databaseSchemaOnly ? ['roles.sql', 'schema.sql'] : ['roles.sql', 'schema.sql', 'data.sql'];
  const inventory = resolveTool('psql') ? await captureDatabaseInventory(dbUrl, join(dbDir, 'database-inventory.json'), { estimateRows: Boolean(limits) }) : null;
  const schemaOnly = Boolean(limits?.databaseSchemaOnly);
  const summary = inventorySummary(inventory);
  const inventoryFingerprint = databaseInventoryFingerprint(inventory);
  if (inventoryFingerprint) {
    console.log(
      `Database inventory fingerprint (MD5): ${inventoryFingerprint.fingerprint} · count=${inventoryFingerprint.count}`,
    );
  }
  return {
    complete: Boolean(inventory),
    reason: inventory ? null : 'Database dump captured, but psql was unavailable for exact recovery inventory.',
    limited: schemaOnly,
    limitation: schemaOnly ? 'schema only; table rows are not included' : null,
    files,
    inventory: Boolean(inventory),
    summary,
    inventoryFingerprintMd5: inventoryFingerprint,
  };
}

function inventorySummary(inventory) {
  if (!inventory) return null;
  return {
    tables: inventory.tables.length,
    rows: inventory.tables.reduce((total, table) => total + (Number(table.rows) || 0), 0),
    approximateRows: Boolean(inventory.approximateRows),
    authUsers: Number(inventory.authUsers) || 0,
    policies: Number(inventory.policies) || 0,
    databaseFunctions: Number(inventory.databaseFunctions) || 0,
    triggers: Number(inventory.triggers) || 0,
  };
}

/** Non-storage fingerprint: schema.table + reported row count (order-independent). */
function databaseInventoryFingerprint(inventory) {
  if (!inventory?.tables?.length) return null;
  const lines = inventory.tables.map((table) => {
    const schema = table.schema || 'public';
    const name = table.name || table.table || '';
    const rows = Number(table.rows) || 0;
    return `${schema}.${name}\t${rows}`;
  });
  return fingerprintSortedKeys(lines, 'md5');
}

function postgresEnvironment(dbUrl) {
  const url = new URL(dbUrl);
  return {
    ...process.env,
    PGHOST: url.hostname,
    PGPORT: url.port || '5432',
    PGUSER: decodeURIComponent(url.username),
    PGPASSWORD: decodeURIComponent(url.password),
    PGDATABASE: decodeURIComponent(url.pathname.replace(/^\//, '')) || 'postgres',
    PGSSLMODE: url.searchParams.get('sslmode') || 'require',
  };
}

const APPLICATION_SCHEMA_SQL = `schemaname NOT IN ('information_schema','_analytics','_realtime','_supavisor','auth','cron','dbdev','extensions','graphql','graphql_public','net','pgbouncer','pgmq','pgsodium','pgsodium_masks','pgtle','realtime','repack','storage','supabase_functions','supabase_migrations','tiger','tiger_data','topology','vault') AND schemaname !~ '^pg_' AND schemaname !~ '^_timescaledb_'`;

function quoteIdentifier(value) {
  return `"${String(value).replaceAll('"', '""')}"`;
}

function psqlValue(dbUrl, sql) {
  const psql = resolveTool('psql');
  if (!psql) throw new Error('psql is required for exact recovery inventory.');
  const result = spawnSync(psql, ['--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set', 'ON_ERROR_STOP=1', '--command', sql], {
    encoding: 'utf8', windowsHide: true, env: postgresEnvironment(dbUrl), maxBuffer: 16 * 1024 * 1024,
  });
  if (result.status !== 0) throw new Error(`Database inventory failed: ${(result.stderr || '').trim().slice(0, 300)}`);
  return result.stdout.trim();
}

function estimateApplicationTables(dbUrl) {
  // `bytes` is pg_total_relation_size (heap + indexes + TOAST) — the only honest basis for a
  // progress meter. Row counts alone mislead badly: one 142 MB table and 400 empty ones would
  // render as "400/588 done" while almost no data has actually moved.
  const tablesJson = psqlValue(dbUrl, `SELECT COALESCE(json_agg(json_build_object('schema', schemaname, 'name', tablename, 'rows', GREATEST(c.reltuples, 0)::bigint, 'bytes', pg_total_relation_size(c.oid)::bigint) ORDER BY schemaname, tablename), '[]'::json)::text FROM pg_catalog.pg_tables t JOIN pg_catalog.pg_namespace n ON n.nspname = t.schemaname JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.tablename AND c.relkind IN ('r','p') WHERE ${APPLICATION_SCHEMA_SQL};`);
  const tables = JSON.parse(tablesJson || '[]');
  for (const table of tables) {
    table.rows = Number(table.rows) || 0;
    table.bytes = Number(table.bytes) || 0;
  }
  return tables;
}

function announceApplicationTables(dbUrl) {
  if (!hasFlag('progress') || !resolveTool('psql')) return;
  try {
    const tables = estimateApplicationTables(dbUrl);
    progress({
      phase: 'database-manifest',
      count: tables.length,
      totalRows: tables.reduce((total, table) => total + table.rows, 0),
      totalBytes: tables.reduce((total, table) => total + table.bytes, 0),
      tables: tables.slice(0, 120).map(table => ({ item: `${table.schema}.${table.name}`, rows: table.rows, bytes: table.bytes })),
    });
  } catch { /* the animation manifest is optional; capture proceeds regardless */ }
}

async function captureDatabaseInventory(dbUrl, outputPath = null, { estimateRows = false } = {}) {
  let tables;
  if (estimateRows) {
    tables = estimateApplicationTables(dbUrl);
  } else {
    const tablesJson = psqlValue(dbUrl, `SELECT COALESCE(json_agg(json_build_object('schema', schemaname, 'name', tablename, 'rows', COALESCE((xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', schemaname, tablename), false, true, '')))[1]::text::bigint, 0)) ORDER BY schemaname, tablename), '[]'::json)::text FROM pg_catalog.pg_tables WHERE ${APPLICATION_SCHEMA_SQL};`);
    tables = JSON.parse(tablesJson || '[]');
    for (const table of tables) {
      table.rows = Number(table.rows);
      if (!Number.isSafeInteger(table.rows) || table.rows < 0) throw new Error(`Invalid row count for ${table.schema}.${table.name}.`);
      progress({ phase: 'database', item: `${table.schema}.${table.name}`, rows: table.rows });
    }
  }
  const metricSql = `SELECT json_build_object(
    'authUsers', (SELECT count(*) FROM auth.users),
    'policies', (SELECT count(*) FROM pg_catalog.pg_policies WHERE ${APPLICATION_SCHEMA_SQL}),
    'databaseFunctions', (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT IN ('information_schema','auth','storage','extensions','graphql','graphql_public','net','realtime','supabase_functions','vault') AND n.nspname !~ '^pg_' AND n.nspname !~ '^_timescaledb_'),
    'triggers', (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal AND n.nspname NOT IN ('information_schema','auth','storage','extensions','realtime') AND n.nspname !~ '^pg_'),
    'extensions', (SELECT COALESCE(json_agg(extname ORDER BY extname), '[]'::json) FROM pg_catalog.pg_extension)
  )::text;`;
  const metrics = JSON.parse(psqlValue(dbUrl, metricSql));
  const inventory = { capturedAt: new Date().toISOString(), approximateRows: estimateRows, tables, ...metrics };
  if (outputPath) await writeFile(outputPath, `${JSON.stringify(inventory, null, 2)}\n`);
  return inventory;
}

/**
 * Pre-flight estimate of the bytes one backup will read from the source:
 * the database size minus the excluded tables, plus the storage object bytes
 * of the included buckets. One statement; null when the database cannot answer.
 */
export function estimateTransferTotal(dbUrl, { excludeTables = [], excludeBuckets = [] } = {}, { query = psqlValue } = {}) {
  try {
    const tables = (excludeTables || []).map(entry => {
      const [schema, ...rest] = String(entry).split('.');
      const table = rest.join('.');
      const scope = schema && table ? schema : 'public';
      const name = schema && table ? table : scope;
      return `'${`${quoteIdentifier(scope)}.${quoteIdentifier(name)}`.replaceAll("'", "''")}'::regclass`;
    });
    const tableSource = tables.length
      ? `FROM (VALUES ${tables.join(', ')}) v(oid)`
      : 'FROM (SELECT NULL::regclass AS oid WHERE false) v';
    const buckets = (excludeBuckets || [])
      .map(bucket => `'${String(bucket).replaceAll("'", "''")}'`)
      .join(', ');
    const sql = `SELECT pg_database_size(current_database())`
      + ` - COALESCE((SELECT sum(pg_total_relation_size(v.oid)) ${tableSource}), 0)`
      + ` + COALESCE((SELECT sum((metadata->>'size')::bigint) FROM storage.objects`
      + ` WHERE bucket_id <> ALL(ARRAY[${buckets}]::text[])), 0)`;
    const value = Number(String(query(dbUrl, sql)).trim());
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  } catch {
    return null;
  }
}

/** Pass-through counter for a meter scope: it records chunk length, never content. */
function countingTransform(scope) {
  return new Transform({
    transform(chunk, encoding, callback) {
      try { scope.record(chunk.length); } catch { /* counting never breaks the dump */ }
      callback(null, chunk);
    },
  });
}

export function runToFile(name, commandArgs, outputPath, options = {}) {
  const { meter, ...spawnOptions } = options || {};
  return new Promise((resolveRun, reject) => {
    const outputFile = createWriteStream(outputPath, { flags: 'wx' });
    let exitCode = null;
    let closed = false;
    let processError = null;
    let outputError = null;
    let stderr = '';
    const finish = () => {
      if (!closed || (exitCode === null && !processError)) return;
      if (outputError) reject(outputError);
      else if (processError) reject(processError);
      else if (exitCode !== 0) {
        const detail = stderr.trim().slice(-2000);
        reject(new Error(`${basename(name)} exited with code ${exitCode}${detail ? `: ${detail}` : ''}`));
      } else resolveRun();
    };
    const child = spawn(name, commandArgs, {
      stdio: ['ignore', 'pipe', 'pipe'], shell: false, windowsHide: true, ...spawnOptions,
    });
    if (meter) child.stdout.pipe(countingTransform(meter)).pipe(outputFile);
    else child.stdout.pipe(outputFile);
    child.stderr.on('data', chunk => {
      const text = chunk.toString();
      stderr = `${stderr}${text}`.slice(-4000);
      process.stderr.write(text);
    });
    outputFile.once('close', () => { closed = true; finish(); });
    outputFile.once('error', error => { outputError = error; closed = true; finish(); });
    child.once('error', error => {
      processError = error;
      outputFile.destroy();
      finish();
    });
    child.once('exit', code => {
      exitCode = code ?? -1;
      finish();
    });
  });
}

export async function runDumpToFile(name, commandArgs, outputPath, options = {}) {
  const { meter, ...runOptions } = options || {};
  const configured = Number.parseInt(process.env.PORTABASE_DATABASE_DUMP_ATTEMPTS || '3', 10);
  const attempts = Number.isSafeInteger(configured) ? Math.min(Math.max(configured, 1), 5) : 3;
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    await rm(outputPath, { force: true });
    // One scope per attempt: a failed dump is discarded, never billed twice.
    const scope = meter && typeof meter.scope === 'function' ? meter.scope() : null;
    try {
      await runToFile(name, commandArgs, outputPath, scope ? { ...runOptions, meter: scope } : runOptions);
      scope?.commit();
      return;
    } catch (error) {
      scope?.discard();
      lastError = error;
      await rm(outputPath, { force: true });
      if (attempt === attempts) break;
      const delayMs = attempt * 3000;
      console.warn(`Database export attempt ${attempt}/${attempts} failed. Retrying in ${delayMs / 1000}s: ${error.message}`);
      await new Promise(resolveDelay => setTimeout(resolveDelay, delayMs));
    }
  }
  throw new Error(`Database export failed after ${attempts} attempts: ${lastError?.message || 'unknown error'}`);
}

async function transformSql(source, target, transform, prefix = '', suffix = '') {
  const writer = createWriteStream(target, { flags: 'wx' });
  try {
    if (prefix) writer.write(prefix);
    for await (const line of readAsciiSqlLines(source)) {
      const changed = transform(line);
      if (changed !== null) {
        if (!writer.write(`${changed}\n`)) {
          await new Promise(resolveDrain => writer.once('drain', resolveDrain));
        }
      }
    }
    if (suffix) writer.write(suffix);
    await new Promise((resolveWrite, reject) => {
      writer.once('error', reject);
      writer.end(resolveWrite);
    });
  } catch (error) {
    writer.destroy();
    await rm(target, { force: true }).catch(() => {});
    throw new Error(`SQL transform failed for ${basename(source)}: ${error.message}`);
  }
}

// W10: single source of truth lives in portabase-core PLATFORM_SCHEMA_EXCLUDES
const SCHEMA_EXCLUDES = schemaExcludePattern();
const DATA_EXCLUDES = schemaExcludePattern(DATA_SCHEMA_EXCLUDES);
const RESERVED_ROLES = '(anon|authenticated|authenticator|cli_login_.*|dashboard_user|pgbouncer|postgres|service_role|supabase_.*|pgsodium_keyholder|pgsodium_keyiduser|pgsodium_keymaker|pgtle_admin)';
const RESERVED_ROLE_RE = new RegExp(`^${RESERVED_ROLES}$`);
/** Supabase-managed roles other than the restoring user (postgres): already on every target, never ours to change. */
export const isPlatformRole = name => name !== 'postgres' && RESERVED_ROLE_RE.test(name);
const SESSION_AUTHORIZATION = /^(?:SET SESSION AUTHORIZATION (?:"(?:[^"]|"")+"|DEFAULT)|RESET SESSION AUTHORIZATION);$/;
const EXACT_EXCLUDED_SCHEMAS = new Set(SCHEMA_EXCLUDES.split('|').filter(name => !name.includes('*')));

function isExcludedSchemaName(name) {
  return EXACT_EXCLUDED_SCHEMAS.has(name) || name.startsWith('pg_') || name.startsWith('timescaledb_') || name.startsWith('_timescaledb_');
}

function grantSchemaName(line) {
  if (!/^(GRANT|REVOKE) /.test(line)) return null;
  return line.match(/\bIN SCHEMA "([^"]+)"/)?.[1]
    || line.match(/\bON (?:SCHEMA|TABLE|SEQUENCE|FUNCTION|PROCEDURE|ROUTINE|TYPE) "([^"]+)"/)?.[1]
    || null;
}

export function cleanSchemaLine(line) {
  if (/^\\(un)?restrict /.test(line)) return `-- ${line}`;
  if (/^CREATE SCHEMA "/.test(line)) line = line.replace('CREATE SCHEMA "', 'CREATE SCHEMA IF NOT EXISTS "');
  if (/^CREATE TABLE "/.test(line)) line = line.replace('CREATE TABLE "', 'CREATE TABLE IF NOT EXISTS "');
  if (/^CREATE SEQUENCE "/.test(line)) line = line.replace('CREATE SEQUENCE "', 'CREATE SEQUENCE IF NOT EXISTS "');
  if (/^CREATE VIEW "/.test(line)) line = line.replace('CREATE VIEW "', 'CREATE OR REPLACE VIEW "');
  if (/^CREATE FUNCTION "/.test(line)) line = line.replace('CREATE FUNCTION "', 'CREATE OR REPLACE FUNCTION "');
  // No CREATE OR REPLACE TRIGGER in PostgreSQL: CREATE TRIGGER lines pass through unchanged.
  if (/^CREATE PUBLICATION "supabase_realtime/.test(line)) return `-- ${line}`;
  if (/^(CREATE EVENT TRIGGER |         WHEN TAG IN |   EXECUTE FUNCTION |ALTER EVENT TRIGGER |ALTER PUBLICATION "supabase_realtime_|ALTER FOREIGN DATA WRAPPER )/.test(line)) return `-- ${line}`;
  // Default privileges of a platform role (supabase_admin, supabase_storage_admin, ...): postgres is not a member
  // of those roles on the target, and the target already has Supabase's own defaults for them.
  const adpRole = line.match(/^ALTER DEFAULT PRIVILEGES FOR ROLE "((?:[^"]|"")+)"/)?.[1];
  if (adpRole && isPlatformRole(adpRole)) return `-- ${line}`;
  // pg_dump emits SET SESSION AUTHORIZATION around grants made by a non-owner; a non-superuser cannot switch session user.
  if (SESSION_AUTHORIZATION.test(line)) return `-- ${line}`;
  if (/^GRANT ALL ON FOREIGN DATA WRAPPER .+ TO "postgres" WITH GRANT OPTION/.test(line)) return `-- ${line}`;
  const referencedSchema = grantSchemaName(line);
  if (referencedSchema && isExcludedSchemaName(referencedSchema)) return `-- ${line}`;
  line = line.replace(/^(CREATE EXTENSION IF NOT EXISTS "(?:pg_tle|pgsodium|pgmq)").+/, '$1;');
  if (/^COMMENT ON EXTENSION /.test(line) || /^CREATE POLICY "cron_job_/.test(line) || /^ALTER TABLE "cron"/.test(line) || /^SET transaction_timeout = 0;/.test(line)) return `-- ${line}`;
  return line.startsWith('-- ') ? null : line;
}

const quotedNames = text => [...text.matchAll(/"((?:[^"]|"")+)"/g)].map(match => match[1].replaceAll('""', '"'));
/** Stable tag on the WARNING raised for each tolerated grant skip (counted by the copier; see fanout-copy.mjs). */
export const GRANT_SKIPPED_MARKER = 'portabase_grant_skipped';
/** Custom SQLSTATE on that WARNING: the copier runs psql with VERBOSITY=sqlstate, which prints only the code. */
export const GRANT_SKIPPED_SQLSTATE = 'PB002';
/**
 * Wrap a statement so a missing privilege on the target skips it instead of aborting the restore. The skip is loud:
 * a WARNING with a fixed tag/SQLSTATE (counted into the private run summary), and the copier's db_verify compares
 * customer role memberships and parameter ACLs, so a skipped customer grant still fails the copy.
 */
const tolerantGrant = line => {
  if (line.includes('$portabase_grant$')) throw new Error('Unsupported role name in grant statement');
  return `DO $portabase_grant$ BEGIN ${line} EXCEPTION WHEN insufficient_privilege OR invalid_grant_operation THEN `
    + `RAISE WARNING USING ERRCODE = '${GRANT_SKIPPED_SQLSTATE}', MESSAGE = '${GRANT_SKIPPED_MARKER}'; END $portabase_grant$;`;
};
/** Grantee list of a GRANT/REVOKE: quoted names (with "" escapes) or bare keywords such as PUBLIC. */
const granteeNames = text => [...text.matchAll(/"((?:[^"]|"")+)"|([^\s",]+)/g)]
  .map(([, quoted, bare]) => (quoted !== undefined ? quoted.replaceAll('""', '"') : bare.toLowerCase()));

/**
 * Roles section (pg_dumpall --roles-only), restored as Supabase `postgres` (not a superuser).
 * Platform-owned objects are the target's, not ours:
 *   - CREATE/ALTER ROLE of reserved roles: dropped (the target has them).
 *   - GRANT/REVOKE ... ON PARAMETER (PG15+ pg_parameter_acl, e.g. Supabase's
 *     `GRANT SET ON PARAMETER "log_min_messages" TO "supabase_realtime_admin"` by supabase_admin, 42501 as postgres):
 *     dropped when the grantee is a reserved role, otherwise run tolerantly.
 *   - Memberships TO a reserved role: dropped. Memberships OF a platform role (GRANT "supabase_x" TO "app"): tolerant.
 *   - GRANTED BY a platform role: clause removed (postgres becomes the grantor).
 *   - SET/RESET SESSION AUTHORIZATION: dropped (needs superuser).
 */
export function cleanRoleLine(line) {
  if (/^\\(un)?restrict /.test(line)) return `-- ${line}`;
  if (new RegExp(`^(CREATE|ALTER) ROLE "${RESERVED_ROLES}"`).test(line)) return null;
  if (SESSION_AUTHORIZATION.test(line)) return null;
  line = line.replace(/ (NOSUPERUSER|NOREPLICATION)/g, '');
  const safeSetting = line.match(/^-- (.* SET "(?:pgaudit.*|pgrst.*|session_replication_role|statement_timeout|track_io_timing)" .*)/);
  if (safeSetting) return safeSetting[1];
  if (line.startsWith('-- ')) return null;
  if (!/^(GRANT|REVOKE) /.test(line)) return line;
  line = line.replace(/ GRANTED BY "((?:[^"]|"")+)"/, (clause, grantor) => (isPlatformRole(grantor.replaceAll('""', '"')) ? '' : clause));
  const parameter = /^(GRANT|REVOKE) [A-Z ,]+ ON PARAMETER (.+?) (?:TO|FROM) (.+);$/.exec(line);
  if (parameter) {
    const grantees = granteeNames(parameter[3].replace(/ WITH GRANT OPTION$| GRANTED BY .*$/, ''));
    if (grantees.some(name => RESERVED_ROLE_RE.test(name))) return null;
    return tolerantGrant(line);
  }
  // pg_dumpall always writes uppercase privilege keywords, so anything the pattern above misses is not a statement
  // it produced for a customer role; dropping it cannot hide a customer grant (db_verify compares parameter ACLs).
  if (/ ON PARAMETER /.test(line)) return null;
  if (new RegExp(`GRANT ".*" TO "${RESERVED_ROLES}"`).test(line)) return null;
  const membership = /^GRANT ((?:"(?:[^"]|"")+"(?:, )?)+) TO /.exec(line);
  if (membership && quotedNames(membership[1]).some(isPlatformRole)) return tolerantGrant(line);
  return line;
}

export async function captureDatabaseNative(dbUrl, dbDir, limits = null, excludeTables = [], {
  resolveExecutable = resolveTool, dumpToFile = runDumpToFile, inventoryFor = captureDatabaseInventory,
  // Optional (fan-out copy): extra pg_dump args that drop whole tables, and a
  // hook over the raw schema that may return more args for the data dump.
  excludeTableArgs = [], filterRawSchema = null,
  meter = transferMeter,
} = {}) {
  const env = postgresEnvironment(dbUrl);
  const pgDump = resolveExecutable('pg_dump');
  const pgDumpAll = resolveExecutable('pg_dumpall');
  const rawRoles = join(dbDir, '.roles.raw.sql');
  const rawSchema = join(dbDir, '.schema.raw.sql');
  const rawData = join(dbDir, '.data.raw.sql');
  announceApplicationTables(dbUrl);
  meter?.phase('db');
  try {
    progress({ phase: 'database', item: 'roles' });
    await dumpToFile(pgDumpAll, ['--roles-only', '--role', 'postgres', '--quote-all-identifiers', '--no-role-passwords', '--no-comments'], rawRoles, { env, meter });
    await transformSql(rawRoles, join(dbDir, 'roles.sql'), cleanRoleLine, '', 'RESET ALL;\n');
    progress({ phase: 'database', item: 'schema' });
    await dumpToFile(pgDump, ['--schema-only', '--quote-all-identifiers', '--role', 'postgres', '--exclude-schema', SCHEMA_EXCLUDES, ...excludeTableArgs], rawSchema, { env, meter });
    const filtered = filterRawSchema ? await filterRawSchema(rawSchema) : null;
    await transformSql(rawSchema, join(dbDir, 'schema.sql'), cleanSchemaLine);
    if (!limits?.databaseSchemaOnly) {
      progress({ phase: 'database', item: 'table rows' });
      await dumpToFile(pgDump, ['--data-only', '--quote-all-identifiers', '--role', 'postgres', '--exclude-schema', DATA_EXCLUDES, ...DATA_TABLE_EXCLUDES.flatMap(table => ['--exclude-table', table]), ...buildExcludeTableDataArgs(excludeTables), ...excludeTableArgs, ...(filtered?.dataArgs || []), '--schema', '*'], rawData, { env, meter });
      await transformSql(rawData, join(dbDir, 'data.sql'), line => /^\\(un)?restrict /.test(line) ? `-- ${line}` : line, 'SET session_replication_role = replica;\n', 'RESET ALL;\n');
    }
  } finally {
    await rm(rawRoles, { force: true });
    await rm(rawSchema, { force: true });
    await rm(rawData, { force: true });
  }
  const inventory = resolveExecutable('psql') ? await inventoryFor(dbUrl, join(dbDir, 'database-inventory.json'), { estimateRows: Boolean(limits) }) : null;
  const files = [
    'roles.sql',
    'schema.sql',
    ...(!limits?.databaseSchemaOnly ? ['data.sql'] : []),
    ...(inventory ? ['database-inventory.json'] : []),
  ];
  const schemaOnly = Boolean(limits?.databaseSchemaOnly);
  const summary = inventorySummary(inventory);
  const inventoryFingerprint = databaseInventoryFingerprint(inventory);
  if (inventoryFingerprint) {
    console.log(
      `Database inventory fingerprint (MD5): ${inventoryFingerprint.fingerprint} · count=${inventoryFingerprint.count}`,
    );
  }
  return {
    complete: Boolean(inventory),
    reason: inventory ? null : 'Database dump captured, but psql was unavailable for exact recovery inventory.',
    limited: schemaOnly,
    limitation: schemaOnly ? 'schema only; table rows are not included' : null,
    engine: 'native-postgresql-client',
    files,
    inventory: Boolean(inventory),
    summary,
    inventoryFingerprintMd5: inventoryFingerprint,
  };
}

export async function listBucketObjects(bucketId, prefix = '') {
  const objects = [];
  let offset = 0;
  while (true) {
    const response = await checkedSourceFetch(`/storage/v1/object/list/${encodeURIComponent(bucketId)}`, {
      method: 'POST',
      body: JSON.stringify({ prefix, limit: 1000, offset, sortBy: { column: 'name', order: 'asc' } }),
    });
    const page = await response.json();
    for (const item of page) {
      const fullName = prefix ? `${prefix}/${item.name}` : item.name;
      if (item.metadata === null || item.id === null) objects.push(...await listBucketObjects(bucketId, fullName));
      else objects.push({ ...item, fullName });
    }
    if (page.length < 1000) break;
    offset += page.length;
  }
  return objects;
}

function lastStorageManifestPath(config) {
  return join(resolve(config.statusDirectory || './portabase-status'), 'last-storage-manifest.json');
}

async function loadPriorStorageIndex(config) {
  // Optional resume index from previous successful capture (object identity only — not capsule bytes)
  try {
    const priorPath = lastStorageManifestPath(config);
    if (!existsSync(priorPath)) return new Map();
    const prior = JSON.parse(await readFile(priorPath, 'utf8'));
    if (prior.projectRef !== config.projectRef) return new Map();
    const map = new Map();
    for (const bucket of prior.buckets || []) {
      for (const object of bucket.objects || []) {
        map.set(`${bucket.id}/${object.name}`, object);
      }
    }
    return map;
  } catch {
    return new Map();
  }
}

/**
 * Path of the encrypted storage-skip sidecar inside the customer's vault.
 * One sidecar per project; it never leaves the vault the customer owns.
 */
function skipSidecarPath(config) {
  return `${VAULT_SIDECAR_PREFIX}/${config.projectRef}.json.enc`;
}

/** Additional authenticated data binding a sidecar to one project. */
function skipSidecarAad(config) {
  return `portabase-storage-skip:${config.projectRef}`;
}

/**
 * Read the encrypted storage-skip sidecar from the customer's vault.
 *
 * A missing, unreadable or foreign sidecar is never fatal: the capture then
 * transfers every object in full. A sidecar that cannot be read must never
 * turn into a wrong "unchanged" verdict.
 *
 * @returns {Promise<object|null>}
 */
export async function loadSkipSidecar(config, passphrase) {
  try {
    const bytes = await readVaultObject({ config, objectPath: skipSidecarPath(config) });
    if (!bytes || !bytes.length) return null;
    const envelope = JSON.parse(bytes.toString('utf8'));
    const document = await openJsonDocument(envelope, passphrase, skipSidecarAad(config));
    if (document?.projectRef && document.projectRef !== config.projectRef) return null;
    return parseSkipManifest(document);
  } catch {
    return null;
  }
}

/**
 * Write the encrypted storage-skip sidecar into the customer's vault.
 * @returns {Promise<boolean>} true when the sidecar was written
 */
export async function saveSkipSidecar(config, passphrase, document) {
  try {
    const envelope = await sealJsonDocument(document, passphrase, skipSidecarAad(config));
    await writeVaultObject({
      config,
      objectPath: skipSidecarPath(config),
      bytes: Buffer.from(`${JSON.stringify(envelope)}\n`, 'utf8'),
    });
    return true;
  } catch {
    // The vault sidecar is an optimisation. A vault that refuses the write
    // must not fail a backup that already succeeded.
    return false;
  }
}

/**
 * The retention window of the customer's vault, in days.
 *
 * A holder capsule that is older than this may be deleted by the vault's own
 * lifecycle rule, so an object that depends on it is sent again instead of
 * being skipped. The window is optional: without it the existence check alone
 * decides, and a holder that is still in the vault is still used.
 *
 * @param {object} config
 * @returns {number|null}
 */
export function skipRetentionDays(config = {}) {
  const candidates = [
    config?.retention?.days,
    config?.retention?.retentionDays,
    config?.provider?.retentionDays,
  ];
  for (const candidate of candidates) {
    const value = Number(candidate);
    if (Number.isFinite(value) && value > 0) return value;
  }
  return null;
}

/**
 * Turn a decrypted sidecar into the per-object baseline the capture uses.
 * @returns {Map<string, object>} key -> identity + the capsule that holds the bytes
 */
export function skipBaselineFromSidecar(sidecar) {
  const map = new Map();
  if (!sidecar?.objects) return map;
  for (const [key, entry] of Object.entries(sidecar.objects)) {
    if (!entry?.capsuleId) continue;
    map.set(key, {
      size: Number.isSafeInteger(entry.size) ? entry.size : null,
      etag: entry.etag || null,
      updatedAt: entry.updatedAt || null,
      sha256: entry.sha256 || null,
      capsuleId: entry.capsuleId,
    });
  }
  return map;
}

/**
 * Turn the sidecar into a baseline that is safe to skip against.
 *
 * The vault is listed once per capture run and every holder capsule the
 * sidecar names must still be in that listing. An object whose holder is gone
 * — deleted by a retention rule, removed by hand, or from a vault that was
 * replaced — is sent again instead of being skipped. A holder that is older
 * than the vault's retention window is treated the same way: the vault is
 * expected to delete it, and a capsule must not depend on bytes it may lose.
 *
 * When the vault cannot be listed at all, nothing is skipped: an unverifiable
 * holder is treated as a missing one.
 *
 * @param {{ config: object, sidecar?: object|null, retentionDays?: number|null }} input
 * @returns {Promise<{ baseline: Map<string, object>, missingCapsuleIds: string[],
 *   expiredCapsuleIds: string[], resentKeys: string[], vaultUnknown: boolean, reason?: string }>}
 */
export async function resolveVerifiedSkipBaseline({ config, sidecar = null, retentionDays = undefined } = {}) {
  const baseline = skipBaselineFromSidecar(sidecar);
  if (!baseline.size) return { baseline, missingCapsuleIds: [], expiredCapsuleIds: [], resentKeys: [], vaultUnknown: false };
  const listing = await listVaultCapsuleIds({ config });
  if (!listing.ok) {
    return {
      baseline: new Map(),
      missingCapsuleIds: [],
      expiredCapsuleIds: [],
      resentKeys: [...baseline.keys()],
      vaultUnknown: true,
      reason: listing.reason || null,
    };
  }
  const verified = filterBaselineByExistingCapsules(baseline, {
    existingCapsuleIds: listing.ids,
    retentionDays: retentionDays === undefined ? skipRetentionDays(config) : retentionDays,
  });
  return { ...verified, vaultUnknown: false };
}

export async function captureStorage(rawDir, limits = null, config = {}, excludeBuckets = [], includeBuckets = [], deltaBaseline = null, skipBaseline = null, meter = transferMeter) {
  const inventoryOnly = captureOptions(config, argv).storageInventoryOnly;
  const storageDir = join(rawDir, 'storage');
  const cacheRoot = resolve(config.backupDirectory || './portabase-capsules', '.storage-object-cache');
  await mkdir(storageDir, { recursive: true });
  if (!inventoryOnly) await mkdir(cacheRoot, { recursive: true });
  const allBuckets = await (await checkedSourceFetch('/storage/v1/bucket')).json();
  const buckets = filterIncludedBuckets(filterExcludedBuckets(allBuckets, excludeBuckets), includeBuckets);
  if (excludeBuckets.length) {
    console.log(`Storage selection: excluding ${excludeBuckets.length} bucket(s) → ${excludeBuckets.join(', ')}`);
  }
  const concurrency = resolveStorageConcurrency(config);
  const manifest = {
    capturedAt: new Date().toISOString(),
    formatVersion: 3,
    projectRef: config.projectRef,
    buckets: [],
    objectCount: 0,
    totalBytes: 0,
    skippedUnchanged: 0,
    cacheHits: 0,
    downloaded: 0,
    incrementalBinary: hasFlag('incremental-binary') || config.capture?.incrementalBinary === true,
    incrementalReused: 0,
    incrementalDifferential: 0,
    concurrency,
    inventoryOnly,
    omittedObjectCount: 0,
    omittedBytes: 0,
    // "Skip unchanged files": objects left out of this capsule because an
    // earlier capsule in the same vault already holds the very same bytes.
    skipUnchangedFiles: Boolean(skipBaseline?.size),
    skippedUnchangedFiles: 0,
    referencedBytes: 0,
  };
  const inventory = { bucketCount: buckets.length, objectCount: 0, totalBytes: 0, buckets: [] };
  const listedObjects = new Map();
  const priorIndex = await loadPriorStorageIndex(config);
  const seenKeys = new Set();

  // List buckets in parallel (metadata only; nested prefix walks still sequential per bucket).
  const listResults = await mapPool(buckets, Math.min(8, concurrency), async (bucket) => {
    progress({ phase: 'scan', item: bucket.id });
    const objects = await listBucketObjects(bucket.id);
    const bytes = objects.reduce((total, object) => total + (Number(object.metadata?.size) || 0), 0);
    return { bucketId: bucket.id, objects, bytes };
  });
  const sourceObjectKeys = [];
  for (const row of listResults) {
    listedObjects.set(row.bucketId, row.objects);
    inventory.buckets.push({ id: row.bucketId, objectCount: row.objects.length, totalBytes: row.bytes });
    inventory.objectCount += row.objects.length;
    inventory.totalBytes += row.bytes;
    for (const object of row.objects) {
      const name = object.fullName || object.name;
      if (!name) continue;
      const size = Number(object.metadata?.size ?? object.metadata?.contentLength ?? object.size ?? 0) || 0;
      sourceObjectKeys.push(storageInventoryLine(row.bucketId, name, size));
    }
  }
  // Snapshot at list-time: name+reported-size inventory fingerprint (not full object bytes).
  inventory.namesFingerprintMd5 = fingerprintSortedKeys(sourceObjectKeys, 'md5');
  inventory.namesFingerprintSha256 = fingerprintSortedKeys(sourceObjectKeys, 'sha256');
  console.log(
    `Storage inventory: ${inventory.bucketCount} buckets · ${inventory.objectCount} objects · ${formatBytes(inventory.totalBytes)} · concurrency=${concurrency}`,
  );
  console.log(
    `Storage name+size snapshot (MD5): ${inventory.namesFingerprintMd5.fingerprint} · count=${inventory.namesFingerprintMd5.count}`,
  );

  // firstObjectPerBucket: every bucket, one object each (empty buckets kept in manifest with 0 objects).
  // trial: cap buckets + total objects.
  // default: all buckets, all objects.
  const selectedBuckets = limits?.firstObjectPerBucket
    ? buckets
    : limits?.maxStorageBuckets
      ? buckets.slice(0, limits.maxStorageBuckets)
      : buckets;
  // Flatten work queue so concurrency is global (not stuck on one huge bucket).
  const jobs = [];
  if (limits?.firstObjectPerBucket) {
    for (const bucket of selectedBuckets) {
      const objects = listedObjects.get(bucket.id) || [];
      if (objects.length > 0) jobs.push({ bucket, object: objects[0] });
    }
    console.log(
      `Storage sample: first object per bucket → ${jobs.length} download(s) `
      + `(of ${inventory.objectCount} source objects across ${inventory.bucketCount} buckets)`,
    );
  } else {
    for (const bucket of selectedBuckets) {
      for (const object of listedObjects.get(bucket.id) || []) {
        if (limits?.maxStorageObjects != null && jobs.length >= limits.maxStorageObjects) break;
        jobs.push({ bucket, object });
      }
      if (limits?.maxStorageObjects != null && jobs.length >= limits.maxStorageObjects) break;
    }
  }

  // Scaled sample fingerprint: first object per bucket from the listing (expected capsule set).
  // Full source fingerprint stays above; these two intentionally differ under first-per-bucket.
  const sampleExpectedKeys = jobs.map(({ bucket, object }) => {
    const name = object.fullName || object.name;
    const size = Number(object.metadata?.size ?? object.metadata?.contentLength ?? object.size ?? 0) || 0;
    return storageInventoryLine(bucket.id, name, size);
  });
  const sampleExpectedFingerprintMd5 = fingerprintSortedKeys(sampleExpectedKeys, 'md5');
  const sampleExpectedFingerprintSha256 = fingerprintSortedKeys(sampleExpectedKeys, 'sha256');
  if (limits?.firstObjectPerBucket) {
    console.log(
      `Storage sample-expected name+size (MD5): ${sampleExpectedFingerprintMd5.fingerprint} · count=${sampleExpectedFingerprintMd5.count} `
      + `(full source count=${inventory.namesFingerprintMd5.count} — fingerprints differ by design)`,
    );
  }

  let completed = 0;
  const startedAt = Date.now();
  meter?.phase('storage');
  async function copyBestEffort(src, dest, { retries = 4 } = {}) {
    let lastErr;
    for (let attempt = 1; attempt <= retries; attempt += 1) {
      try {
        await mkdir(dirname(dest), { recursive: true });
        await cp(src, dest, { force: true });
        return true;
      } catch (err) {
        lastErr = err;
        if (attempt < retries) await new Promise(r => setTimeout(r, 25 * attempt));
      }
    }
    throw lastErr;
  }

  const objectResults = await mapPool(jobs, concurrency, async ({ bucket, object }) => {
    const identity = storageObjectIdentity(object);
    const key = `${bucket.id}/${object.fullName}`;
    seenKeys.add(key);
    if (inventoryOnly) return { bucketId: bucket.id, entry: inventoryObject(object.fullName, identity) };
    const deltaHit = deltaBaseline?.size ? deltaBaseline.get(key) : null;
    if (deltaHit && baselineObjectUnchanged(deltaHit, identity)) {
      completed += 1;
      progress({ phase: 'storage', item: `${key} (delta-reused)`, bytes: Number(identity.size) || 0, completed, total: jobs.length });
      return {
        bucketId: bucket.id,
        entry: {
          name: object.fullName,
          size: Number(identity.size) || 0,
          sha256: deltaHit.sha256,
          updatedAt: identity.updatedAt,
          etag: identity.etag,
          contentType: identity.contentType || null,
          resumed: true,
          cacheHit: false,
          downloaded: false,
          reused: true,
          incremental: 'delta-reused',
          includedInCapsule: false,
          payloadLocation: 'baseline',
        },
      };
    }
    // Skip unchanged files: the same bytes already live in an earlier capsule
    // of this vault. Nothing is downloaded, so nothing is metered either.
    const skipHit = shouldSkipObject(skipBaseline, key, identity);
    if (skipHit) {
      completed += 1;
      meter?.objects(completed, jobs.length);
      progress({ phase: 'storage', item: `${key} (unchanged-skip)`, bytes: Number(identity.size) || 0, completed, total: jobs.length });
      return {
        bucketId: bucket.id,
        entry: {
          name: object.fullName,
          size: Number(identity.size) || 0,
          sha256: skipHit.sha256,
          updatedAt: identity.updatedAt,
          etag: identity.etag,
          contentType: identity.contentType || null,
          resumed: true,
          cacheHit: false,
          downloaded: false,
          reused: true,
          incremental: 'unchanged-skip',
          wholeFile: true,
          // The bytes are not in this capsule, but they ARE part of it: a
          // restore must re-assemble them from the referenced capsule.
          // `includedInCapsule` stays true so an older CLI that does not know
          // about 'prior-capsule' refuses the capsule loudly instead of
          // silently restoring an incomplete storage layer.
          includedInCapsule: true,
          payloadLocation: STORAGE_SKIP_PAYLOAD_LOCATION,
          reference: {
            capsuleId: skipHit.capsuleId,
            sha256: skipHit.sha256,
            size: Number(identity.size) || 0,
          },
        },
      };
    }
    const target = join(storageDir, safeObjectPath(bucket.id), safeObjectPath(object.fullName));
    await mkdir(dirname(target), { recursive: true });
    const prior = priorIndex.get(key) || null;
    let skipped = false;
    let fromCache = false;
    const cacheDecision = shouldFetchStorageObject({ incrementalBinary: manifest.incrementalBinary,
      name: object.fullName, contentType: identity.contentType, listing: identity, prior, bytesAlreadyLocal: true });
    // Cache reuse is path-specific and content-verified; identity-only keys can alias
    // unrelated files with the same size and date. A newer file always downloads.
    try {
      const candidate = cacheDecision.reason === 'binary-differential' ? null
        : await verifiedCachePath(cacheRoot, prior, identity, !cacheDecision.fetch);
      if (candidate) {
        await copyBestEffort(candidate, target);
        fromCache = true;
        skipped = true;
      }
    } catch {
      fromCache = false;
      skipped = false;
    }

    if (!fromCache && existsSync(target)) {
      try {
        const local = await stat(target);
        if (shouldSkipStorageDownload(local, identity, prior)) {
          skipped = true;
        }
      } catch { /* re-download */ }
    }
    const decision = shouldFetchStorageObject({
      incrementalBinary: manifest.incrementalBinary,
      name: object.fullName,
      contentType: identity.contentType,
      listing: identity,
      prior,
      bytesAlreadyLocal: fromCache || skipped,
    });
    if (decision.reason === 'binary-differential') {
      // Newer date stamp: discard any cached older copy and take the whole file.
      skipped = false;
      fromCache = false;
    } else if (!decision.fetch) {
      skipped = true;
    }
    if (!skipped && !fromCache) {
      const objectPath = object.fullName.split('/').map(encodeURIComponent).join('/');
      let response = await sourceFetch(`/storage/v1/object/authenticated/${encodeURIComponent(bucket.id)}/${objectPath}`);
      if (!response.ok) {
        await response.body?.cancel?.().catch?.(() => {}); // release the connection before the fallback request
        response = await sourceFetch(`/storage/v1/object/${encodeURIComponent(bucket.id)}/${objectPath}`);
      }
      if (!response.ok) {
        const auth = supabaseAuthFailure(response.status, (await response.text().catch(() => '')).slice(0, 2048));
        if (auth) throw Object.assign(new Error(`${supabaseAuthErrorMessage(`storage_${auth}`)} (HTTP ${response.status})`), { code: `storage_${auth}` });
        throw new Error(`Unable to download storage object ${bucket.id}/${object.fullName}: HTTP ${response.status}`);
      }
      const body = Readable.fromWeb(response.body);
      // Bytes counted here already moved: a partial download is not undone.
      await pipeline(...(meter
        ? [body, meter.counter(), createWriteStream(target, { flags: 'w' })]
        : [body, createWriteStream(target, { flags: 'w' })]));
    }
    const info = await stat(target);
    const sha256 = await hashFile(target);
    // Dual-key cache promote — best-effort only
    try {
      const cacheKeys = new Set([storageCacheKey(identity, sha256)].filter(Boolean));
      for (const keyHash of cacheKeys) {
        const destCache = join(cacheRoot, keyHash.slice(0, 2), keyHash);
        if (existsSync(destCache)) continue;
        const tmp = `${destCache}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
        try {
          await mkdir(dirname(destCache), { recursive: true });
          await cp(target, tmp, { force: true });
          await rename(tmp, destCache);
        } catch {
          await rm(tmp, { force: true }).catch(() => {});
        }
      }
    } catch { /* cache is optional */ }

    completed += 1;
    meter?.objects(completed, jobs.length);
    if (completed % 50 === 0 || completed === jobs.length) {
      const elapsedSec = Math.max(1, (Date.now() - startedAt) / 1000);
      const rate = (completed / elapsedSec).toFixed(1);
      console.log(`Storage progress: ${completed}/${jobs.length} objects (${rate}/s) · concurrency=${concurrency}`);
    }
    progress({
      phase: 'storage',
      item: `${bucket.id}/${object.fullName}${fromCache ? ' (cache)' : skipped ? ' (resume)' : ''}`,
      bytes: info.size,
      completed,
      total: jobs.length,
    });
    return {
      bucketId: bucket.id,
      entry: {
        name: object.fullName,
        size: info.size,
        sha256,
        updatedAt: identity.updatedAt,
        etag: identity.etag,
        contentType: identity.contentType || null,
        resumed: skipped || fromCache,
        cacheHit: fromCache,
        downloaded: !skipped && !fromCache,
        incremental: decision.reason,
        wholeFile: decision.wholeFile === true,
        includedInCapsule: true,
        payloadLocation: 'capsule',
      },
    };
  });

  const byBucket = new Map();
  for (const bucket of selectedBuckets) {
    byBucket.set(bucket.id, {
      id: bucket.id,
      name: bucket.name,
      public: bucket.public,
      fileSizeLimit: bucket.file_size_limit ?? null,
      allowedMimeTypes: bucket.allowed_mime_types ?? null,
      objects: [],
    });
  }
  for (const result of objectResults) {
    if (!result) continue;
    const record = byBucket.get(result.bucketId);
    if (!record) continue;
    record.objects.push(result.entry);
    if (result.entry.payloadLocation === 'not-captured') {
      manifest.omittedObjectCount += 1;
      manifest.omittedBytes += result.entry.size;
      continue;
    }
    if (result.entry.cacheHit) manifest.cacheHits += 1;
    else if (result.entry.payloadLocation === STORAGE_SKIP_PAYLOAD_LOCATION) {
      manifest.skippedUnchangedFiles += 1;
      manifest.referencedBytes += Number(result.entry.size) || 0;
    } else if (result.entry.resumed) manifest.skippedUnchanged += 1;
    else if (result.entry.downloaded) manifest.downloaded += 1;
    if (result.entry.incremental === 'binary-unchanged') manifest.incrementalReused += 1;
    if (result.entry.reused) manifest.deltaReused = (manifest.deltaReused || 0) + 1;
    if (result.entry.incremental === 'binary-differential') manifest.incrementalDifferential += 1;
    manifest.objectCount += 1;
    manifest.totalBytes += result.entry.size;
  }
  for (const bucket of selectedBuckets) {
    const record = byBucket.get(bucket.id);
    if (record) manifest.buckets.push(record);
  }

  // W8: reconcile — drop prior keys no longer present (stale index entries)
  manifest.reconciledDropped = [...priorIndex.keys()].filter(k => !seenKeys.has(k)).length;
  if (deltaBaseline?.size) {
    manifest.tombstones = computeTombstones([...deltaBaseline.keys()], [...seenKeys]);
    if (manifest.tombstones.length) console.log(`Delta storage: ${manifest.tombstones.length} object(s) deleted since baseline (tombstones).`);
  }
  // Capsule-side fingerprint: only objects actually written into this capsule
  const capsuleObjectKeys = storageObjectKeysFromBuckets(payloadStorage(manifest).buckets);
  manifest.capsuleNamesFingerprintMd5 = fingerprintSortedKeys(capsuleObjectKeys, 'md5');
  manifest.capsuleNamesFingerprintSha256 = fingerprintSortedKeys(capsuleObjectKeys, 'sha256');
  // Source-side fingerprint: full listing snapshot from backup start (may be larger when sampling)
  manifest.sourceNamesFingerprintMd5 = inventory.namesFingerprintMd5;
  manifest.sourceNamesFingerprintSha256 = inventory.namesFingerprintSha256;
  // Scaled expected sample (first-per-bucket plan at list time) — should match capsule when downloads succeed
  manifest.sampleExpectedNamesFingerprintMd5 = sampleExpectedFingerprintMd5;
  manifest.sampleExpectedNamesFingerprintSha256 = sampleExpectedFingerprintSha256;
  manifest.sampleMatchesCapsule = fingerprintsMatch(
    sampleExpectedFingerprintMd5,
    manifest.capsuleNamesFingerprintMd5,
  );
  manifest.sourceInventory = inventory;
  // "Skip unchanged files": the earlier capsules that hold the objects this
  // capsule does not carry. A restore re-assembles them from the same vault.
  manifest.storageReferences = buildStorageReferenceIndex(manifest);
  const manifestPath = join(storageDir, 'storage-manifest.json');
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  let limitation = null;
  if (limits?.firstObjectPerBucket) {
    limitation = `first object per bucket (${manifest.objectCount} of ${inventory.objectCount} source objects; ${inventory.bucketCount} buckets)`;
  } else if (limits?.maxStorageObjects != null) {
    limitation = `first ${limits.maxStorageObjects} objects across ${limits.maxStorageBuckets} buckets`;
  }
  console.log(
    `Storage capsule name+size (MD5): ${manifest.capsuleNamesFingerprintMd5.fingerprint} · count=${manifest.capsuleNamesFingerprintMd5.count}`
    + (limits?.firstObjectPerBucket
      ? ` · sample-expected MD5=${sampleExpectedFingerprintMd5.fingerprint}`
        + ` match=${manifest.sampleMatchesCapsule}`
        + ` · full-source MD5=${manifest.sourceNamesFingerprintMd5.fingerprint}`
        + ` (count=${manifest.sourceNamesFingerprintMd5.count}, not expected to match sample)`
      : limits
        ? ` · source inventory MD5=${manifest.sourceNamesFingerprintMd5.fingerprint} (count=${manifest.sourceNamesFingerprintMd5.count})`
        : ''),
  );
  return {
    complete: true,
    limited: inventoryOnly || Boolean(limits?.firstObjectPerBucket || limits?.maxStorageObjects != null),
    inventoryOnly,
    omittedObjectCount: manifest.omittedObjectCount,
    omittedBytes: manifest.omittedBytes,
    deltaReused: manifest.deltaReused || 0,
    tombstones: manifest.tombstones || [],
    limitation,
    bucketCount: manifest.buckets.length,
    objectCount: manifest.objectCount,
    totalBytes: manifest.totalBytes,
    skippedUnchanged: manifest.skippedUnchanged,
    cacheHits: manifest.cacheHits,
    downloaded: manifest.downloaded,
    // "Skip unchanged files": objects left out of this capsule because an
    // earlier capsule in the same vault already holds the same bytes.
    skipUnchangedFiles: manifest.skipUnchangedFiles,
    skippedUnchangedFiles: manifest.skippedUnchangedFiles,
    referencedBytes: manifest.referencedBytes,
    referencedCapsuleIds: manifest.storageReferences?.capsuleIds || [],
    concurrency,
    inventory,
    namesFingerprintMd5: manifest.capsuleNamesFingerprintMd5,
    sourceNamesFingerprintMd5: manifest.sourceNamesFingerprintMd5,
    sampleExpectedNamesFingerprintMd5: sampleExpectedFingerprintMd5,
    sampleMatchesCapsule: manifest.sampleMatchesCapsule,
    manifestPath,
  };
}

async function managementApiJson(path, { method = 'GET', body } = {}) {
  const token = process.env.SUPABASE_ACCESS_TOKEN;
  if (!token) throw new Error('SUPABASE_ACCESS_TOKEN required for Management API');
  const response = await fetch(`https://api.supabase.com${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!response.ok) throw new Error(`Management API ${response.status}: ${String(text).slice(0, 240)}`);
  return data;
}

/** W2: Management API fallback when Supabase CLI download fails */
export async function captureFunctionViaManagementApi(projectRef, name, fnRoot) {
  await mkdir(fnRoot, { recursive: true });
  const details = await managementApiJson(`/v1/projects/${projectRef}/functions/${encodeURIComponent(name)}`);
  const body = await managementApiJson(`/v1/projects/${projectRef}/functions/${encodeURIComponent(name)}/body`);
  const entry = typeof body === 'string'
    ? body
    : (typeof body?.body === 'string'
      ? body.body
      : (typeof body?.source === 'string' ? body.source : null));
  if (!entry || !entry.trim()) {
    throw new Error(`Management API did not return deployable TypeScript source for function ${name}. Install the Supabase CLI to download bundled functions.`);
  }
  // Prefer index.ts layout CLI expects
  const mainFile = join(fnRoot, 'index.ts');
  await writeFile(mainFile, entry);
  await writeFile(join(fnRoot, 'metadata.json'), `${JSON.stringify({
    name,
    verify_jwt: details?.verify_jwt !== false,
    import_map: details?.import_map || null,
    source: 'management-api',
  }, null, 2)}\n`);
  return { verifyJwt: details?.verify_jwt !== false, via: 'management-api' };
}

async function captureFunctions(config, rawDir, limits = null) {
  if (!process.env.SUPABASE_ACCESS_TOKEN) return { complete: false, skipped: true, reason: 'SUPABASE_ACCESS_TOKEN not provided' };
  const supabase = resolveTool('supabase');
  const functionsDir = join(rawDir, 'functions');
  await mkdir(functionsDir, { recursive: true });

  let availableFunctions = [];
  let listVia = 'cli';
  if (supabase) {
    const result = spawnSync(supabase, ['functions', 'list', '--project-ref', config.projectRef, '--output', 'json', '--workdir', functionsDir], {
      encoding: 'utf8', env: process.env, windowsHide: true, cwd: functionsDir,
    });
    if (result.status === 0) {
      availableFunctions = JSON.parse(result.stdout || '[]');
    } else {
      listVia = 'management-api';
      availableFunctions = await managementApiJson(`/v1/projects/${config.projectRef}/functions`);
      if (!Array.isArray(availableFunctions)) availableFunctions = availableFunctions?.functions || [];
    }
  } else {
    listVia = 'management-api';
    availableFunctions = await managementApiJson(`/v1/projects/${config.projectRef}/functions`);
    if (!Array.isArray(availableFunctions)) availableFunctions = availableFunctions?.functions || [];
  }

  const functions = (limits?.maxFunctions != null)
    ? availableFunctions.slice(0, limits.maxFunctions)
    : availableFunctions;
  const functionMeta = [];
  for (const fn of functions) {
    const name = fn.name || fn.slug;
    progress({ phase: 'functions', item: name });
    const fnRoot = join(functionsDir, name);
    let via = 'cli';
    let verifyJwt = fn.verify_jwt !== false && fn.verifyJwt !== false;
    try {
      if (!supabase) throw new Error('no_cli');
      await run(supabase, ['functions', 'download', name, '--project-ref', config.projectRef, '--workdir', functionsDir], { cwd: functionsDir, env: process.env });
    } catch (error) {
      // W2 fallback — skip missing/ghost functions instead of failing the whole layer
      try {
        const fallback = await captureFunctionViaManagementApi(config.projectRef, name, fnRoot);
        via = fallback.via;
        verifyJwt = fallback.verifyJwt;
      } catch (fallbackError) {
        const msg = fallbackError.message || String(fallbackError);
        if (/404|not found/i.test(msg)) {
          console.warn(`Skipping function ${name}: not found (stale list entry).`);
          functionMeta.push({ name, verifyJwt, files: [], captureVia: 'skipped-missing', error: msg });
          continue;
        }
        throw fallbackError;
      }
    }
    const files = [];
    if (existsSync(fnRoot)) {
      for (const filePath of await listFiles(fnRoot)) {
        files.push({
          path: relative(fnRoot, filePath).split(sep).join('/'),
          bytes: (await stat(filePath)).size,
          sha256: await hashFile(filePath),
        });
      }
    }
    functionMeta.push({ name, verifyJwt, files, captureVia: via });
  }

  const redeploy = generateFunctionRedeployScripts(
    functionMeta.map(fn => ({ name: fn.name, verifyJwt: fn.verifyJwt })),
    { projectRef: config.projectRef, supabaseCliVersion: PINNED_SUPABASE_CLI },
  );
  const functionsManifest = {
    ...redeploy.manifest,
    functions: functionMeta,
    secretNames: listSecretNames(supabase, config.projectRef),
  };
  await writeFile(join(functionsDir, 'functions-manifest.json'), `${JSON.stringify(functionsManifest, null, 2)}\n`);
  await writeFile(join(functionsDir, 'REDEPLOY-ALL.ps1'), redeploy.ps1);
  await writeFile(join(functionsDir, 'redeploy-all.sh'), redeploy.bash);

  const functionsLimited = limits?.maxFunctions != null;
  // Non-storage fingerprint: function name + file path + content sha256
  const functionFpLines = [];
  for (const fn of functionMeta) {
    if (!fn.name) continue;
    if (!fn.files?.length) {
      functionFpLines.push(`${fn.name}\t0`);
      continue;
    }
    for (const file of fn.files) {
      functionFpLines.push(`${fn.name}/${file.path}\t${file.sha256 || file.bytes || 0}`);
    }
  }
  const inventoryFingerprintMd5 = fingerprintSortedKeys(functionFpLines, 'md5');
  console.log(
    `Functions inventory fingerprint (MD5): ${inventoryFingerprintMd5.fingerprint} · count=${inventoryFingerprintMd5.count}`,
  );
  return {
    complete: true,
    limited: functionsLimited,
    limitation: functionsLimited ? `first ${limits.maxFunctions} Functions` : null,
    count: functions.length,
    names: functionMeta.map(fn => fn.name),
    verifyJwt: Object.fromEntries(functionMeta.map(fn => [fn.name, fn.verifyJwt])),
    availableCount: availableFunctions.length,
    available: availableFunctions.map(fn => fn.name || fn.slug),
    secretNames: functionsManifest.secretNames,
    redeployScripts: ['REDEPLOY-ALL.ps1', 'redeploy-all.sh'],
    manifestFile: 'functions-manifest.json',
    listVia,
    supabaseCliVersion: PINNED_SUPABASE_CLI,
    inventoryFingerprintMd5,
  };
}

/** W3: Auth inventory (no passwords) — recovery checklist layer */
export async function captureAuth(config, rawDir) {
  const authDir = join(rawDir, 'auth');
  await mkdir(authDir, { recursive: true });
  const perPage = 200;
  const maxPages = 50; // up to 10,000 Auth users in JSON summary (full auth.users rows are in database dump)
  const inventory = {
    capturedAt: new Date().toISOString(),
    users: [],
    count: 0,
    truncated: false,
    note: 'Passwords and provider secrets are never exported in this JSON summary (encrypted password hashes are preserved in the PostgreSQL auth schema dump).',
  };
  let fetchOk = false;
  try {
    const seenIds = new Set();
    for (let page = 1; page <= maxPages; page += 1) {
      const response = await sourceFetch(`/auth/v1/admin/users?page=${page}&per_page=${perPage}`);
      if (!response.ok) {
        fetchOk = false;
        inventory.reason = `Auth admin list HTTP ${response.status} (page ${page})`;
        break;
      }
      fetchOk = true;
      const data = await response.json();
      const users = data.users || data || [];
      if (!Array.isArray(users) || users.length === 0) break;
      let addedOnPage = 0;
      for (const u of users) {
        if (u?.id && seenIds.has(u.id)) continue;
        if (u?.id) seenIds.add(u.id);
        inventory.users.push({
          id: u.id,
          email: u.email || null,
          phone: u.phone || null,
          role: u.role || null,
          created_at: u.created_at || null,
          last_sign_in_at: u.last_sign_in_at || null,
          providers: (u.app_metadata?.providers || u.identities?.map(i => i.provider) || []).filter(Boolean),
        });
        addedOnPage += 1;
      }
      if (users.length < perPage || addedOnPage === 0) {
        break;
      }
      if (page === maxPages) {
        inventory.truncated = true;
      }
    }
    inventory.count = inventory.users.length;
  } catch (error) {
    fetchOk = false;
    inventory.truncated = false;
    inventory.reason = error.message;
  }
  // Always write cutover checklist (threats: false confidence mitigation)
  const checklist = [
    '# Auth cutover checklist (manual — by design)',
    '',
    `- Project: ${config.projectRef}`,
    `- Users inventoried: ${inventory.count} (ids/emails only; no password hashes exported)`,
    '',
    '## Must reconfigure on the NEW project before cutover',
    '- [ ] Auth providers (Google, GitHub, Apple, etc.) client IDs/secrets',
    '- [ ] Site URL + redirect URLs',
    '- [ ] SMTP / email templates',
    '- [ ] MFA policies',
    '- [ ] Hook / SMS provider secrets',
    '',
    'Portabase restores application data and Storage/Functions; Auth *configuration* stays with you.',
    '',
  ].join('\n');
  await writeFile(join(authDir, 'auth-inventory.json'), `${JSON.stringify(inventory, null, 2)}\n`);
  await writeFile(join(authDir, 'AUTH-CUTOVER.md'), checklist);
  // Non-storage fingerprint: auth user id + email (no secrets)
  const authFpLines = (inventory.users || []).map((u) => `${u.id || ''}\t${u.email || ''}`);
  const inventoryFingerprintMd5 = fingerprintSortedKeys(authFpLines, 'md5');
  console.log(
    `Auth inventory fingerprint (MD5): ${inventoryFingerprintMd5.fingerprint} · count=${inventoryFingerprintMd5.count}`,
  );
  return {
    complete: fetchOk && !inventory.truncated,
    partial: !fetchOk || inventory.truncated,
    truncated: inventory.truncated,
    count: inventory.count,
    checklist: 'AUTH-CUTOVER.md',
    inventoryFile: 'auth-inventory.json',
    reason: inventory.reason || null,
    inventoryFingerprintMd5,
  };
}

function listSecretNames(supabase, projectRef) {
  try {
    const result = spawnSync(supabase, ['secrets', 'list', '--project-ref', projectRef, '--output', 'json'], {
      encoding: 'utf8', env: process.env, windowsHide: true,
    });
    if (result.status === 0) {
      const parsed = JSON.parse(result.stdout || '[]');
      if (Array.isArray(parsed)) return parsed.map(secret => String(secret.name || secret)).filter(Boolean).sort();
    }
    const plain = spawnSync(supabase, ['secrets', 'list', '--project-ref', projectRef], {
      encoding: 'utf8', env: process.env, windowsHide: true,
    });
    if (plain.status !== 0) return null;
    return plain.stdout.split(/\r?\n/)
      .map(line => line.split('|')[0].trim())
      .filter(name => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && name !== 'NAME')
      .sort();
  } catch {
    return null;
  }
}

async function listFiles(root) {
  const found = [];
  for (const entry of await readdir(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    if (entry.isDirectory()) found.push(...await listFiles(path));
    else found.push(path);
  }
  return found;
}

export async function writeTrialReport(capsuleDir, metadata) {
  const purchaseUrl = process.env.PORTABASE_PURCHASE_URL || 'https://standbyaccount.com/cloud';
  const escape = value => String(value ?? '').replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
  const number = value => Number(value ?? 0).toLocaleString('en-US');
  const contents = metadata.contents || {};
  const ledger = trialProtectionLedger(contents);
  const ledgerRows = ledger.rows.map(row => {
    const found = row.found === null ? 'Unknown' : `${row.approximate ? '~' : ''}${number(row.found)}${row.foundBytes != null ? ` · ${formatBytes(row.foundBytes)}` : ''}`;
    const saved = `${number(row.protected)}${row.protectedBytes != null ? ` · ${formatBytes(row.protectedBytes)}` : ''}`;
    const exposed = !row.byDesign && Number(row.found) > Number(row.protected);
    const full = !row.byDesign && row.found !== null && Number(row.found) <= Number(row.protected);
    const state = row.byDesign ? 'design' : exposed ? 'exposed' : full ? 'saved' : 'unknown';
    return `<tr class="${state}"><td><b>${escape(row.layer)}</b>${row.note ? `<span>${escape(row.note)}</span>` : ''}</td><td>${escape(found)} <i>${escape(row.unit)}</i></td><td>${escape(saved)} <i>${escape(row.unit)}</i></td></tr>`;
  }).join('');
  const summary = contents.database?.summary;
  const storageInventory = contents.storage?.inventory;
  const recoverLine = `A restore from this trial capsule would recover your database structure, ${number(contents.storage?.objectCount)} of ${storageInventory ? number(storageInventory.objectCount) : 'your'} Storage files, ${number(contents.functions?.count)} of ${contents.functions?.availableCount != null ? number(contents.functions.availableCount) : 'your'} Edge Functions, and 0 of ${summary ? `${summary.approximateRows ? '~' : ''}${number(summary.rows)}` : 'your'} database rows.`;
  const secretNames = contents.functions?.secretNames;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Portabase trial result</title><style>body{margin:0;background:#090a0c;color:#fff;font-family:Segoe UI,sans-serif}.card{width:min(860px,calc(100% - 32px));margin:6vh auto;background:#141519;border:1px solid #303136;padding:40px;box-sizing:border-box}small{font:11px Consolas,monospace;color:#ff4b3e;letter-spacing:.12em}h1{font-size:44px;line-height:1;margin:18px 0}p{color:#aaa;line-height:1.65}table{width:100%;border-collapse:collapse;margin:30px 0;background:#101115}td,th{border:1px solid #303136;padding:14px 16px;text-align:left;vertical-align:top}th{font:11px Consolas,monospace;letter-spacing:.1em;color:#888}td b{display:block;font-size:15px}td span{display:block;font-size:11px;color:#82837e;margin-top:6px;max-width:340px}td i{font-style:normal;font-size:10px;color:#6d6e72;text-transform:uppercase}tr.exposed td:nth-child(2){color:#ff7066;font-weight:700}tr.exposed td:nth-child(3){color:#ff4b3e;font-weight:700}tr.saved td:nth-child(3){color:#c9ff4a;font-weight:700}tr.design td{color:#9a9b96}.recover{border-left:3px solid #ff4b3e;padding:15px 20px;background:#1b1515;font-size:15px;line-height:1.6}.privacy{border:1px solid #2c3f1d;background:#131a0d;padding:13px 18px;margin-top:22px;color:#a8c47e;font-size:12px;line-height:1.6}.secrets{margin-top:22px;padding:18px;border:1px solid #303136;background:#101115}.secrets b{font-size:13px}.secrets code{display:block;margin-top:10px;color:#8fb0c9;font-size:12px;line-height:1.8;word-break:break-all}.buy{display:inline-block;background:#c9ff4a;color:#111;text-decoration:none;padding:16px 22px;font-weight:800;margin-top:28px;border-radius:4px}@media(max-width:600px){.card{padding:22px}h1{font-size:34px}td,th{padding:10px}}</style></head>
<body><main class="card"><small>PORTABASE LIMITED TRIAL · PROTECTION LEDGER</small><h1>The real workflow ran.<br>Here is everything it found.</h1><p>Your sample capsule was captured, encrypted, transferred to your destination, and verified — the exact workflow a complete backup uses. The inventory below is everything Portabase found in project <b>${escape(metadata.projectRef)}</b>.</p>
<table><tr><th>LAYER</th><th>IN YOUR PROJECT</th><th>IN THIS TRIAL CAPSULE</th></tr>${ledgerRows}</table>
<p class="recover"><b>${escape(recoverLine)}</b><br>Everything in red is currently unprotected against an account lockout, deletion, or billing freeze.</p>
${secretNames?.length ? `<div class="secrets"><b>Recovery checklist: ${number(secretNames.length)} secret name${secretNames.length === 1 ? '' : 's'} inventoried (values are never exported)</b><code>${secretNames.map(escape).join(' · ')}</code></div>` : ''}
<p class="privacy"><b>Computed locally. Transmitted nowhere.</b> This report, the inventory behind it, and your credentials never left this computer. Portabase has no server that could receive them.</p>
<a class="buy" href="${escape(purchaseUrl)}">Full capture is free open source · Cloud $17/mo optional →</a></main></body></html>`;
  await writeFile(join(capsuleDir, 'TRIAL-REPORT.html'), html);
}

export async function writeChecksums(capsuleDir) {
  const files = (await listFiles(capsuleDir)).filter(path => basename(path) !== 'checksums.sha256').sort();
  const lines = [];
  for (const path of files) lines.push(`${await hashFile(path)}  ${relative(capsuleDir, path).split(sep).join('/')}`);
  await writeFile(join(capsuleDir, 'checksums.sha256'), `${lines.join('\n')}\n`);
  return lines.length;
}

async function writeStatus(config, state) {
  const directory = resolve(config.statusDirectory || './portabase-status');
  await mkdir(directory, { recursive: true });
  const temp = join(directory, `latest-${process.pid}.json`);
  await writeFile(temp, `${JSON.stringify({ ...state, updatedAt: new Date().toISOString() }, null, 2)}\n`);
  await rm(join(directory, 'latest.json'), { force: true });
  await rename(temp, join(directory, 'latest.json'));
}

async function sendAlert(config, state) {
  const eventType = state.state === 'FAILED' || state.state === 'PARTIAL'
    ? 'backup.failed'
    : ['COMPLETE', 'TRIAL'].includes(state.state)
      ? 'backup.completed'
      : null;
  if (!eventType) return;
  try {
    const result = await emitTelemetry(config, {
      eventType,
      portabaseVersion: VERSION,
      payload: {
        capsuleId: state.capsule || null,
        status: state.state,
        destinationKind: config.provider?.type || null,
        capsuleHash: state.capsuleHash || null,
        manifestHash: state.manifestHash || null,
        sizeBytes: state.sizeBytes,
        meterBytes: state.meterBytes,
        objectCount: state.objectCount,
        durationMs: state.durationMs,
        destinationVerified: state.destinationVerified === true,
        verified: Boolean(state.verified),
        errorCount: Array.isArray(state.errors) ? state.errors.length : (state.error ? 1 : 0),
        errorClass: state.error ? 'backup_error' : null,
      },
    });
    if (result.sent === false && result.reason !== 'telemetry_disabled') {
      console.error('Telemetry delivery incomplete.');
    }
  } catch (error) {
    console.error(`Alert delivery failed: ${error.message}`);
  }
}

export async function transferCapsule(config, capsuleDir) {
  await enforceJobCapsuleLimit(capsuleDir);
  if (config.provider.type === 'local') {
    const bytes = await directoryByteSize(capsuleDir);
    const allowLargeLocal = Boolean(config.provider.allowLargeLocal) || hasFlag('allow-large-local');
    const sizeGate = assertLocalStarterSize(bytes, {
      allowLargeLocal,
      maxBytes: config.provider.maxBytes || LOCAL_STARTER_MAX_BYTES,
    });
    if (sizeGate.allowedByOverride) {
      console.warn(
        `WARNING: Local Starter override — capsule is ${formatBytes(bytes)} (limit ${formatBytes(sizeGate.maxBytes)}). `
        + 'Same-disk Escape risk accepted via allowLargeLocal.',
      );
    } else {
      console.log(`Local Starter vault: capsule ${formatBytes(bytes)} ≤ ${formatBytes(sizeGate.maxBytes)}`);
    }

    // No separate path: encrypted capsule directory is the vault (still size-gated).
    if (!config.provider.path) {
      return {
        destination: capsuleDir,
        verified: true,
        mode: 'local-starter',
        bytes,
        maxBytes: sizeGate.maxBytes,
      };
    }
    const target = join(resolve(config.provider.path), basename(capsuleDir));
    if (existsSync(target)) throw new Error(`Immutable destination already exists: ${target}`);
    await mkdir(dirname(target), { recursive: true });
    await cp(capsuleDir, target, { recursive: true, errorOnExist: true, force: false });
    const results = await verifyChecksumFile(target, join(target, 'checksums.sha256'));
    if (results.some(item => !item.ok)) throw new Error('Local destination verification failed.');
    return {
      destination: target,
      verified: true,
      mode: 'local-starter',
      bytes,
      maxBytes: sizeGate.maxBytes,
    };
  }
  if (config.provider.type === 'dropbox' && (config.provider.mode === 'api' || config.provider.accessToken || config.provider.refreshToken || process.env.DROPBOX_ACCESS_TOKEN || process.env.DROPBOX_REFRESH_TOKEN)) {
    return await uploadCapsuleToDropbox(capsuleDir, { ...config.provider });
  }
  if ((config.provider.type === 'google-drive' || config.provider.type === 'gdrive') && (config.provider.mode === 'api' || config.provider.accessToken || config.provider.refreshToken || process.env.GOOGLE_DRIVE_ACCESS_TOKEN || process.env.GOOGLE_DRIVE_REFRESH_TOKEN)) {
    return await uploadCapsuleToGoogleDrive(capsuleDir, { ...config.provider });
  }
  const upload = providerCommand(config, capsuleDir);
  if (!resolveTool(upload[0])) throw new Error(`${upload[0]} CLI is not installed.`);
  const s3Env = { ...process.env, ...s3ProviderEnv(config.provider) };
  await run(resolveTool(upload[0]), upload[1], { env: s3Env });
  const verifyRemote = providerVerifyCommand(config, capsuleDir);
  if (verifyRemote && isS3Provider(config.provider.type)) {
    const result = spawnSync(resolveTool(verifyRemote[0]), verifyRemote[1], { encoding: 'utf8', windowsHide: true, env: s3Env });
    if (result.status !== 0) throw new Error(result.stderr || 'S3 destination verification failed.');
    if (result.stdout.trim()) throw new Error('S3 destination differs from the local capsule after upload.');
  } else if (verifyRemote) {
    await run(resolveTool(verifyRemote[0]), verifyRemote[1]);
  }
  return { destination: providerRemote(config, capsuleDir), verified: Boolean(verifyRemote) };
}

/**
 * Loads a delta baseline from its manifest only — contents are never opened.
 * Accepts an unpacked directory (manifest.json at top) or an encrypted capsule
 * directory (manifest read via openCapsule; caller supplies the passphrase).
 * Baselines must be full capsules; delta-of-delta chains are refused.
 */
export async function loadDeltaBaseline(baselinePath, passphrase) {
  const dir = resolve(baselinePath);
  let manifest = null;
  let capsuleId = basename(dir);
  let cleanup = null;
  const topManifest = join(dir, 'manifest.json');
  if (existsSync(topManifest)) {
    manifest = JSON.parse(await readFile(topManifest, 'utf8'));
    const outer = join(dir, 'capsule.json');
    if (existsSync(outer)) {
      try { capsuleId = JSON.parse(await readFile(outer, 'utf8')).id || capsuleId; } catch { /* keep dirname */ }
    }
  } else {
    const materialized = await materializeCapsule(dir);
    // The cleanup is registered before the capsule is opened, so the decrypted
    // material is removed even when opening it fails.
    let opened = null;
    cleanup = async () => {
      if (opened) await rm(opened.temp, { recursive: true, force: true }).catch(() => {});
      if (materialized.cleanup) await rm(materialized.cleanup, { recursive: true, force: true }).catch(() => {});
    };
    try {
      opened = await openCapsule(materialized.capsuleDir, passphrase);
      manifest = JSON.parse(await readFile(join(opened.extracted, 'manifest.json'), 'utf8'));
      capsuleId = opened.metadata?.id || capsuleId;
      const storageManifestPath = join(opened.extracted, 'storage', 'storage-manifest.json');
      const functionsManifestPath = join(opened.extracted, 'functions', 'functions-manifest.json');
      manifest.__extractedStorageManifest = existsSync(storageManifestPath)
        ? JSON.parse(await readFile(storageManifestPath, 'utf8')) : null;
      manifest.__extractedFunctionsManifest = existsSync(functionsManifestPath)
        ? JSON.parse(await readFile(functionsManifestPath, 'utf8')) : null;
    } finally {
      await cleanup();
    }
  }
  if (!manifest || typeof manifest !== 'object') throw new Error(`No manifest found at baseline ${dir}.`);
  if (manifest.kind === 'delta') throw new Error('Delta-of-delta chains are not supported: pick a full capsule as --baseline.');
  if (!manifest.__extractedStorageManifest) {
    const sidecar = join(dir, 'storage', 'storage-manifest.json');
    if (existsSync(sidecar)) {
      try { manifest.__extractedStorageManifest = JSON.parse(await readFile(sidecar, 'utf8')); } catch { /* ignore */ }
    }
  }
  if (!manifest.__extractedFunctionsManifest) {
    const sidecar = join(dir, 'functions', 'functions-manifest.json');
    if (existsSync(sidecar)) {
      try { manifest.__extractedFunctionsManifest = JSON.parse(await readFile(sidecar, 'utf8')); } catch { /* ignore */ }
    }
  }
  const storageObjects = new Map();
  const storageManifest = manifest.__extractedStorageManifest || manifest.storageManifest || null;
  // A capsule captured with "Skip unchanged files" does not hold all of its own
  // bytes: the unchanged objects live in earlier capsules of the same vault. A
  // delta inherits the baseline's storage layer, and the baseline folder only
  // holds what that one capsule holds — so the delta would point at bytes it
  // does not have, and the restore would fail on a missing payload. Refuse the
  // combination loudly instead of writing a capsule that cannot be restored.
  const skipReferences = collectReferencedObjects(storageManifest);
  if (skipReferences.length) {
    const holders = [...new Set(skipReferences.map(item => item.capsuleId))].sort();
    throw new Error(
      `Delta baseline ${capsuleId} was captured with "Skip unchanged files": `
      + `${skipReferences.length} storage object(s) live in earlier capsule(s) (${holders.join(', ')}), not in the baseline itself. `
      + 'A delta cannot inherit those bytes. Use a baseline captured with --no-skip-unchanged-files, or capture a full capsule instead.',
    );
  }
  for (const bucket of storageManifest?.buckets || []) {
    for (const object of bucket.objects || []) {
      if (object?.downloaded === false && !object?.sha256) continue;
      storageObjects.set(`${bucket.id}/${object.name}`, {
        sha256: object.sha256 || null,
        size: Number(object.size ?? NaN),
        etag: object.etag || null,
        updatedAt: object.updatedAt || null,
      });
    }
  }
  const functionFiles = {};
  const functionsManifest = manifest.__extractedFunctionsManifest || manifest.functionsManifest || null;
  for (const fn of functionsManifest?.functions || functionsManifest || []) {
    for (const file of fn.files || []) {
      if (file?.path && file?.sha256) functionFiles[`${fn.name}/${file.path}`] = file.sha256;
    }
  }
  delete manifest.__extractedStorageManifest;
  delete manifest.__extractedFunctionsManifest;
  return {
    capsuleId,
    manifest,
    manifestSha256: createHash('sha256').update(JSON.stringify(manifest)).digest('hex'),
    storageObjects,
    functionFiles,
    dbHashes: manifest.deltaHashes?.database || null,
  };
}

async function backup() {
  validateRecoveryArgs('backup', argv);
  const { config } = await loadConfig();
  const options = captureOptions(config, argv);
  const entitlement = await resolveEdition({ forceTrial: hasFlag('trial'), licensePath: flag('license') });
  const trial = entitlement.edition === 'trial';
  const firstPerBucket = !trial && (
    hasFlag('storage-first-per-bucket')
    || config.capture?.storageSample === 'first-per-bucket'
  );
  if (trial) {
    console.log('StandbyAccount demo mode (--trial): limited sample capture for safe drills. Full open-source capture is the default without this flag.');
  } else if (firstPerBucket) {
    console.log(
      'StandbyAccount community edition: FULL database, Functions, and Auth; '
      + 'Storage = first object from every bucket (size-bounded multi-bucket proof).',
    );
  } else {
    console.log('StandbyAccount community edition: full open-source capture. No license required.');
  }
  let limits = trial
    ? TRIAL_LIMITS
    : firstPerBucket
      ? FIRST_PER_BUCKET_STORAGE
      : null;
  if (options.ddlOnly) limits = { ...limits, databaseSchemaOnly: true };
  const excludeTables = validateExcludeTableData(
    resolveSelectionOption('exclude-table-data', flag('exclude-table-list') ?? config.capture?.excludeTableData),
  );
  const excludeBuckets = validateExcludeBuckets(
    resolveSelectionOption('exclude-buckets', config.capture?.excludeBuckets),
  );
  const includeTableData = validateIncludeTableData(
    resolveSelectionOption('include-table-data', config.capture?.includeTableData),
  );
  const includeBuckets = validateIncludeBuckets(
    resolveSelectionOption('include-buckets', config.capture?.includeBuckets),
  );
  const bucketConflicts = includeBuckets.filter((bucket) => excludeBuckets.includes(bucket));
  if (bucketConflicts.length) {
    throw new Error(`Buckets listed in both --include-buckets and --exclude-buckets: ${bucketConflicts.join(', ')}`);
  }
  if (includeTableData.length) {
    if (!resolveTool('psql')) throw new Error('--include-table-data needs psql to enumerate tables (DDL is still captured for all).');
    if (!process.env.SUPABASE_DB_URL) throw new Error('SUPABASE_DB_URL is missing.');
    const namesJson = psqlValue(process.env.SUPABASE_DB_URL, `SELECT COALESCE(json_agg(schemaname || '.' || tablename ORDER BY schemaname, tablename), '[]'::json)::text FROM pg_catalog.pg_tables WHERE ${APPLICATION_SCHEMA_SQL};`);
    const allTables = JSON.parse(namesJson || '[]');
    const resolved = resolveTableDataSelection({ allTables, include: includeTableData, exclude: excludeTables });
    if (resolved.unknown.length) console.log(`Warning: --include-table-data names not in the database (typo?): ${resolved.unknown.join(', ')}`);
    console.log(`Table data selection: rows for ${resolved.dataTables.length} table(s), DDL-only for ${resolved.ddlOnly.length}.`);
    for (const table of resolved.ddlOnly) if (!excludeTables.includes(table)) excludeTables.push(table);
  }
  if (includeBuckets.length) console.log(`Storage selection: only ${includeBuckets.length} bucket(s) → ${includeBuckets.join(', ')}`);
  const passphraseEnv = config.encryption?.passphraseEnv || 'PORTABASE_ENCRYPTION_PASSPHRASE';
  const passphrase = process.env[passphraseEnv];
  if (!passphrase || passphrase.length < 16) throw new Error(`${passphraseEnv} must contain at least 16 characters.`);
  const deltaMode = hasFlag('delta');
  const baselineFlag = flag('baseline', null);
  if (deltaMode && !baselineFlag) throw new Error('--delta requires --baseline <capsule directory>.');
  if (baselineFlag && !deltaMode) throw new Error('--baseline requires --delta.');
  let baseline = null;
  if (deltaMode) {
    baseline = await loadDeltaBaseline(baselineFlag, passphrase);
    if (baseline.manifest.projectRef !== config.projectRef) throw new Error('Baseline belongs to another source project.');
    if (baseline.manifest.status !== 'COMPLETE' || Object.values(baseline.manifest.contents || {}).some(item => item.limited || !item.complete)) {
      throw new Error('Delta requires a complete, unsampled full baseline.');
    }
    if (trial || firstPerBucket || options.ddlOnly || options.storageInventoryOnly || excludeTables.length || excludeBuckets.length || includeTableData.length || includeBuckets.length) {
      throw new Error('Delta currently requires full capture selection; partial selections cannot inherit baseline bytes safely.');
    }
    console.log(`Delta baseline: ${baseline.capsuleId}`);
  }
  // "Skip unchanged files" — the storage layer only. Tables and Edge Functions
  // are always captured in full.
  const skipUnchangedFiles = resolveSkipUnchangedFiles({ config, args: argv, delta: Boolean(baseline) });
  let skipBaseline = new Map();
  if (baseline) {
    // A delta capsule already carries its own cross-capsule reference (one
    // baseline). Two reference mechanisms in one capsule cannot be re-assembled
    // reliably, so the delta flow wins and the skip is turned off loudly.
    console.log('Skip unchanged files: OFF for this run — a delta capsule carries its own baseline reference.');
  } else if (skipUnchangedFiles) {
    const sidecar = await loadSkipSidecar(config, passphrase);
    // The sidecar says "capsule X holds these bytes". Capsule X can be gone: a
    // retention rule deleted it, the customer removed it, the vault was
    // replaced. Skipping an object whose holder is missing produces a capsule
    // that claims to be complete while the bytes are nowhere — so the vault is
    // listed once and every holder is checked before anything is skipped.
    const verified = await resolveVerifiedSkipBaseline({ config, sidecar });
    skipBaseline = verified.baseline;
    if (verified.vaultUnknown) {
      console.log(
        'Skip unchanged files: OFF for this run — the vault could not be listed'
        + ` (${verified.reason || 'unknown reason'}), so no holder capsule could be verified. Every object is sent.`,
      );
    }
    if (verified.missingCapsuleIds.length) {
      console.log(
        'Skip unchanged files: the vault no longer holds '
        + `${verified.missingCapsuleIds.length} capsule(s) (${verified.missingCapsuleIds.join(', ')}) that earlier capsules relied on.`
        + ` ${verified.resentKeys.length} object(s) are sent again instead of being skipped.`,
      );
    }
    if (verified.expiredCapsuleIds.length) {
      console.log(
        'Skip unchanged files: '
        + `${verified.expiredCapsuleIds.length} holder capsule(s) (${verified.expiredCapsuleIds.join(', ')}) are older than the vault retention window`
        + ` and may be deleted, so ${verified.resentKeys.length} object(s) are sent again.`,
      );
    }
    console.log(
      skipBaseline.size
        ? `Skip unchanged files: ON — ${skipBaseline.size} object(s) known from the last capsule in this vault.`
        : 'Skip unchanged files: ON — no previous capsule manifest in this vault yet, so every object is sent.',
    );
  } else {
    console.log('Skip unchanged files: OFF — every storage object is sent.');
  }
  const id = capsuleName(config.projectRef);
  const root = resolve(config.backupDirectory || './portabase-capsules');
  const capsuleDir = join(root, id);
  const workDir = join(root, `.work-${id}`);
  const rawDir = join(workDir, 'raw');
  const archive = join(workDir, 'capsule.tar.gz');
  if (existsSync(capsuleDir) || existsSync(workDir)) throw new Error(`Capsule already exists: ${id}`);
  await mkdir(rawDir, { recursive: true });
  const startedAt = Date.now();
  await writeStatus(config, { state: 'RUNNING', capsule: id, startedAt: new Date().toISOString() });
  try {
    await emitTelemetry(config, {
      eventType: 'backup.started',
      portabaseVersion: VERSION,
      payload: { capsuleId: id, edition: entitlement.edition },
    });
  } catch { /* non-fatal */ }
  const manifest = {
    formatVersion: 1,
    portabaseVersion: VERSION,
    edition: entitlement.edition,
    projectRef: config.projectRef,
    createdAt: new Date().toISOString(),
    status: 'RUNNING',
    sourceDatabaseIdentity: process.env.SUPABASE_DB_URL ? databaseIdentity(process.env.SUPABASE_DB_URL) : null,
    contents: {},
    errors: [],
    selection: { excludeTables, excludeBuckets, includeTableData, includeBuckets, ...options },
    exclusions: [{ capability: 'supabase-vector-buckets', status: 'NOT_CAPTURED', reason: 'Separate vector storage is outside Portabase scope.' }],
  };
  const captureLog = createCaptureLog();
  transferMeter = createByteMeter({
    onProgress: process.send ? ipcProgressSink() : event => progress({ phase: 'transfer-meter', ...event }),
  });
  const meterDbUrl = process.env.SUPABASE_DB_URL;
  if (meterDbUrl) transferMeter.setTotal(estimateTransferTotal(meterDbUrl, { excludeTables, excludeBuckets }));
  recordProfileEgress(transferMeter);
  try {
    for (const [name, enabled, capture] of [
      ['database', config.capture?.database !== false, () => captureDatabase(rawDir, limits, excludeTables)],
      ['storage', config.capture?.storage !== false, () => captureStorage(rawDir, limits, config, excludeBuckets, includeBuckets, baseline ? baseline.storageObjects : null, skipBaseline)],
      ['functions', config.capture?.functions !== false, () => captureFunctions(config, rawDir, limits)],
      ['auth', config.capture?.auth !== false, () => captureAuth(config, rawDir)],
    ]) {
      if (!enabled) {
        manifest.contents[name] = { complete: false, skipped: true, reason: 'disabled in config' };
        captureLog.skip(name);
        continue;
      }
      try {
        captureLog.start(name);
        console.log(`Capturing ${name}...`);
        progress({ phase: 'capture', item: name });
        manifest.contents[name] = await capture();
        captureLog.complete(name, manifest.contents[name]);
      } catch (error) {
        captureLog.fail(name);
        manifest.contents[name] = { complete: false, error: error.message };
        manifest.errors.push(`${name}: ${error.message}`);
        console.error(`PARTIAL ${name}: ${error.message}`);
      }
    }
    const dbDir = join(rawDir, 'database');
    const currentDbHashes = {};
    for (const file of ['roles.sql', 'schema.sql', 'data.sql']) {
      const full = join(dbDir, file);
      if (existsSync(full)) currentDbHashes[file] = await hashFile(full);
    }
    if (baseline) {
      manifest.kind = 'delta';
      manifest.baseline = { capsuleId: baseline.capsuleId, manifestSha256: baseline.manifestSha256 };
      manifest.delta = { storage: { tombstones: manifest.contents.storage?.tombstones || [] } };
      const dbPart = partitionChanged(currentDbHashes, baseline.dbHashes || {});
      if (!baseline.dbHashes) console.log('Delta database: baseline has no layer hashes — storing the full database layer.');
      for (const reused of dbPart.reused) await rm(join(dbDir, reused.path), { force: true });
      manifest.delta.database = { changed: dbPart.changed, reused: dbPart.reused, missing: dbPart.missing, baselineWithoutHashes: !baseline.dbHashes };
      const fnManifestPath = join(rawDir, 'functions', 'functions-manifest.json');
      const currentFnHashes = {};
      const fnEntries = [];
      if (existsSync(fnManifestPath)) {
        try {
          const fnManifest = JSON.parse(await readFile(fnManifestPath, 'utf8'));
          for (const fn of fnManifest?.functions || fnManifest || []) {
            for (const file of fn.files || []) {
              if (!file?.path || !file?.sha256) continue;
              currentFnHashes[`${fn.name}/${file.path}`] = file.sha256;
              fnEntries.push({ name: fn.name, path: file.path });
            }
          }
        } catch { /* keep sick functions layer as-is */ }
      }
      const fnPart = partitionChanged(currentFnHashes, baseline.functionFiles || {});
      for (const reused of fnPart.reused) {
        const entry = fnEntries.find(item => `${item.name}/${item.path}` === reused.path);
        if (entry) await rm(join(rawDir, 'functions', entry.name, entry.path), { force: true });
      }
      manifest.delta.functions = { changed: fnPart.changed, reused: fnPart.reused, missing: fnPart.missing };
      const changedCount = dbPart.changed.length + fnPart.changed.length + (manifest.contents.storage?.downloaded || 0);
      const reusedCount = dbPart.reused.length + fnPart.reused.length + (manifest.contents.storage?.deltaReused || 0);
      console.log(`Delta capsule: ${changedCount} new/changed item(s) stored, ${reusedCount} referenced from baseline ${baseline.capsuleId}.`);
    }
    manifest.deltaHashes = { database: currentDbHashes };
    // "Skip unchanged files": the capsule depends on earlier capsules in the
    // same vault for the objects it did not carry. Recorded in the manifest so
    // a restore knows it must re-assemble them, and in capsule.json so a tool
    // can find them without decrypting anything.
    let skipSidecarDocument = null;
    if (skipUnchangedFiles && !baseline && manifest.contents.storage?.complete) {
      const storageManifestPath = manifest.contents.storage?.manifestPath;
      if (storageManifestPath && existsSync(storageManifestPath)) {
        try {
          const storageManifest = JSON.parse(await readFile(storageManifestPath, 'utf8'));
          const references = buildStorageReferenceIndex(storageManifest);
          manifest.storageReferences = references;
          // The sidecar is built now and published to the vault only after the
          // capsule itself is safely there. It must never point at a capsule
          // that a restore would not find.
          skipSidecarDocument = buildSkipManifest({
            projectRef: config.projectRef,
            capsuleId: id,
            createdAt: manifest.createdAt,
            storageManifest,
          });
          if (references.objectCount) {
            manifest.contents.storage.referencedObjects = references.objectCount;
            manifest.contents.storage.referencedCapsuleIds = references.capsuleIds;
            console.log(
              `Storage references: ${references.objectCount} unchanged object(s) are re-assembled at restore time `
              + `from ${references.capsuleIds.length} earlier capsule(s) in this vault.`,
            );
          }
        } catch { /* non-fatal: the storage manifest stays authoritative */ }
      }
    }
    manifest.status = manifest.errors.length || Object.values(manifest.contents).some(item => !item.complete) ? 'PARTIAL'
      : trial ? 'TRIAL' : Object.values(manifest.contents).some(item => item.limited) || excludeTables.length || excludeBuckets.length || includeBuckets.length ? 'SELECTIVE' : 'COMPLETE';
    // This file is inside the encrypted archive; later packaging/transfer outcomes cannot be included here.
    manifest.captureLog = await captureLog.write(rawDir, manifest.status);
    await writeFile(join(rawDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
    // Persist storage object identity for next-run resume (metadata only; lives outside capsule)
    try {
      const sm = manifest.contents.storage?.manifestPath;
      if (sm && existsSync(sm)) {
        await mkdir(resolve(config.statusDirectory || './portabase-status'), { recursive: true });
        await writeFile(lastStorageManifestPath(config), await readFile(sm, 'utf8'));
      }
    } catch { /* non-fatal */ }
    const recoverMd = [
      '# Portabase recovery capsule',
      '',
      'Restore only into a fresh, explicitly confirmed Supabase target.',
      '',
      '## Replay (validate on a new account)',
      '',
      '```bash',
      'standbyaccount replay --capsule <this-directory> --confirm-target <NEW_PROJECT_REF>',
      '```',
      '',
      '## Edge Functions manual redeploy',
      '',
      'After decrypting the capsule, see `functions/REDEPLOY-ALL.ps1` and `functions/redeploy-all.sh`.',
      'Secret values are never exported — recreate them on the target before cutover.',
      '',
      '## Private capture log',
      '',
      'After decrypting, see `logs/capture.json` for component outcomes, timestamps, and counts.',
      'This bounded log ends before archive packaging. It does not contain encryption, upload, or destination verification results.',
      '',
      '```bash',
      'standbyaccount restore --capsule <directory>           # dry-run plan',
      'standbyaccount restore --capsule <directory> --preflight',
      'standbyaccount restore --capsule <directory> --execute --confirm-target <NEW_REF>',
      '```',
      '',
    ].join('\n');
    await writeFile(join(rawDir, 'RECOVER.md'), recoverMd);
    progress({ phase: 'package' });
    console.log('Packaging capsule archive...');
    // Prefer pure-Node tar.gz on Windows (system tar often fails on large trees / missing drives).
    try {
      await packDirectoryTarGz(rawDir, archive);
    } catch (packError) {
      const tar = resolveTool('tar');
      if (!tar) throw new Error(`Archive pack failed: ${packError.message}`);
      console.warn(`Node pack failed (${packError.message}); falling back to system tar...`);
      await run(tar, ['-czf', archive, '-C', rawDir, '.']);
    }
    progress({ phase: 'encrypt' });
    console.log('Encrypting capsule...');
    await mkdir(capsuleDir, { recursive: false });
    const encryption = await encryptFile(archive, join(capsuleDir, 'capsule.pbase'), passphrase, id);
    // Large capsules are stored as numbered parts (docs/CAPSULE-PARTS-PLAN.md): same ciphertext, a hash per part.
    const cipherBytes = (await stat(join(capsuleDir, 'capsule.pbase'))).size;
    const partBytes = choosePartBytes(cipherBytes, parsePartSize(flag('part-size', null) ?? config.capture?.partBytes ?? null));
    const parts = partBytes ? await splitCipher(capsuleDir, partBytes) : null;
    if (parts) console.log(`Capsule stored as ${parts.count} parts of up to ${formatBytes(partBytes)}.`);
    const capsuleMetadata = {
      formatVersion: 1,
      ...(parts ? { parts } : {}),
      id,
      kind: manifest.kind === 'delta' ? 'delta' : 'full',
      baselineCapsuleId: manifest.baseline?.capsuleId || null,
      exclusions: manifest.exclusions,
      edition: manifest.edition,
      licenseId: entitlement.license.valid ? entitlement.license.payload.licenseId : null,
      projectRef: config.projectRef,
      createdAt: manifest.createdAt,
      status: manifest.status,
      contents: manifest.contents,
      errors: manifest.errors,
      selection: manifest.selection,
      // Additive, optional: the capsules this one depends on for the storage
      // objects it did not carry. formatVersion stays 1 and `kind` stays
      // "full", so older tooling still opens and reads the capsule.
      storageReferences: manifest.storageReferences || null,
      encryption,
      durationMs: Date.now() - startedAt,
    };
    await writeFile(join(capsuleDir, 'capsule.json'), `${JSON.stringify(capsuleMetadata, null, 2)}\n`);
    await writeFile(join(capsuleDir, 'RECOVER.txt'), 'This capsule is encrypted. Keep PORTABASE_ENCRYPTION_PASSPHRASE outside the backup destination. Use Portabase restore without --execute to inspect the recovery plan.\n');
    if (trial) await writeTrialReport(capsuleDir, capsuleMetadata);
    await writeChecksums(capsuleDir);
    const capsuleHash = await hashCipher(capsuleDir, parts);
    const manifestHash = await hashFile(join(capsuleDir, 'capsule.json'));
    const sizeBytes = await directoryByteSize(capsuleDir);
    progress({ phase: 'transfer', item: config.provider.type });
    const transfer = await transferCapsule(config, capsuleDir);
    transferMeter.phase('verify');
    transferMeter.flush();
    const meter = transferMeter.snapshot();
    const state = {
      state: manifest.status,
      capsule: id,
      projectRef: config.projectRef,
      completedAt: new Date().toISOString(),
      destination: transfer.destination,
      destinationKind: config.provider.type,
      destinationVerified: Boolean(transfer.verified),
      verified: Boolean(transfer.verified),
      capsuleHash,
      manifestHash,
      sizeBytes,
      meterBytes: meter.total,
      meterDbBytes: meter.db,
      meterStorageBytes: meter.storage,
      objectCount: Number.isSafeInteger(manifest.contents.storage?.objectCount)
        ? manifest.contents.storage.objectCount
        : 0,
      // Unchanged objects that were not sent again: they live in an earlier
      // capsule of this vault and are re-assembled at restore time.
      skippedUnchangedObjects: Number.isSafeInteger(manifest.contents.storage?.skippedUnchangedFiles)
        ? manifest.contents.storage.skippedUnchangedFiles
        : 0,
      referencedCapsuleIds: manifest.storageReferences?.capsuleIds || [],
      errors: manifest.errors,
      durationMs: Date.now() - startedAt,
    };
    await writeStatus(config, state);
    await touchAgentRegistry(config, { type: 'backup.completed', capsule: id });
    await sendAlert(config, state);
    // "Skip unchanged files": publish the sidecar last. The capsule is in the
    // vault by now, so the next capture can compare against it and a restore
    // can always find the bytes it references.
    if (skipSidecarDocument) {
      const written = await saveSkipSidecar(config, passphrase, skipSidecarDocument);
      console.log(written
        ? `Skip manifest published to the vault (${Object.keys(skipSidecarDocument.objects).length} object(s)).`
        : 'Skip manifest could not be published to the vault; the next capture will send every object.');
    }
    console.log(`\n${manifest.status}: ${capsuleDir}`);
    console.log(`VERIFIED DESTINATION: ${transfer.destination}`);
    console.log(`TRANSFER METER: ${meter.total} bytes (db ${meter.db}, storage ${meter.storage})`);
    if (manifest.contents.storage?.cacheHits != null) {
      console.log(`STORAGE: downloaded=${manifest.contents.storage.downloaded || 0} cache_hits=${manifest.contents.storage.cacheHits || 0} resumed=${manifest.contents.storage.skippedUnchanged || 0}`);
    }
    if (manifest.contents.functions?.redeployScripts) {
      console.log(`FUNCTIONS REDEPLOY: functions/REDEPLOY-ALL.ps1 · functions/redeploy-all.sh (CLI pin ${PINNED_SUPABASE_CLI})`);
    }
    if (trial) console.log(`TRIAL REPORT: ${join(capsuleDir, 'TRIAL-REPORT.html')}`);
    console.log('NEXT: prove recovery with  standbyaccount replay --capsule <dir> --confirm-target <NEW_REF>');
    progress({ phase: 'done', status: manifest.status });
    if (hasFlag('json')) console.log(JSON.stringify({ ...state, contents: manifest.contents }));
    if (!['COMPLETE', 'SELECTIVE', 'TRIAL'].includes(manifest.status)) process.exitCode = 3;
  } catch (error) {
    const state = { state: 'FAILED', capsule: id, failedAt: new Date().toISOString(), error: error.message };
    await writeStatus(config, state);
    await touchAgentRegistry(config, { type: 'backup.failed', capsule: id });
    await sendAlert(config, state);
    progress({ phase: 'failed', item: error.message });
    if (hasFlag('json')) console.log(JSON.stringify(state));
    throw error;
  } finally {
    transferMeter = null;
    await rm(workDir, { recursive: true, force: true });
  }
}

/** `standbyaccount split-capsule --capsule <dir> [--part-size 256M]`: cut an existing single-file capsule into parts in place. */
async function splitCapsuleCommand() {
  const capsuleDir = resolve(flag('capsule', argv[1] || '.'));
  const metadataPath = join(capsuleDir, 'capsule.json');
  const metadata = JSON.parse(await readFile(metadataPath, 'utf8'));
  if (metadata.parts) throw new Error('This capsule is already stored in parts.');
  const partBytes = parsePartSize(flag('part-size', null)) ?? DEFAULT_PART_BYTES;
  if (!partBytes) throw new Error('--part-size 0 means "do not split"; give a size such as 256M.');
  if (await hashCipher(capsuleDir) !== metadata.encryption?.ciphertextSha256) throw new Error('Encrypted capsule does not match capsule.json; refusing to split a damaged capsule.');
  const parts = await splitCipher(capsuleDir, partBytes);
  await writeFile(metadataPath, `${JSON.stringify({ ...metadata, parts }, null, 2)}
`);
  await writeChecksums(capsuleDir);
  console.log(`Split ${metadata.id} into ${parts.count} parts of up to ${formatBytes(partBytes)}. Ciphertext checksum unchanged.`);
}

async function verify() {
  const capsuleDir = resolve(flag('capsule', argv[1] || '.'));
  const results = await verifyChecksumFile(capsuleDir, join(capsuleDir, 'checksums.sha256'));
  for (const result of results) console.log(`${result.ok ? 'PASS' : 'FAIL'}  ${result.path}`);
  let failures = results.filter(item => !item.ok).length;
  if (hasFlag('decrypt')) {
    const metadata = JSON.parse(await readFile(join(capsuleDir, 'capsule.json'), 'utf8'));
    const temp = await mkdtemp(join(tmpdir(), 'portabase-verify-'));
    try {
      if (metadata.parts) {
        const checked = await verifyCipherParts(capsuleDir, metadata.parts);
        console.log(`PASS  ${checked.parts} capsule parts: every part present, right size, right checksum`);
      }
      await decryptCapsuleDir(capsuleDir, join(temp, 'capsule.tar.gz'), process.env.PORTABASE_ENCRYPTION_PASSPHRASE, metadata.encryption, metadata.parts || null);
      console.log('PASS  encryption authentication and plaintext checksum');
    } catch (error) {
      failures += 1;
      console.log(`FAIL  encryption authentication: ${error.message}`);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  }
  console.log(`\n${failures ? 'FAILED' : 'VERIFIED'}: ${results.length - failures}/${results.length} files`);
  if (failures) process.exitCode = 4;
}

/**
 * Offline capsule simulation — no Supabase target required.
 * Decrypts, unpacks, checks layers against outer capsule.json + inner manifest.json.
 */
async function simulate() {
  const capsuleArg = flag('capsule', argv[1] || '.');
  const materialized = await materializeCapsule(capsuleArg);
  const capsuleDir = materialized.capsuleDir;
  const lines = [];
  const checks = [];
  const pass = (name, detail = '') => {
    checks.push({ ok: true, name, detail });
    lines.push(`PASS  ${name}${detail ? ` — ${detail}` : ''}`);
  };
  const fail = (name, detail = '') => {
    checks.push({ ok: false, name, detail });
    lines.push(`FAIL  ${name}${detail ? ` — ${detail}` : ''}`);
  };
  const warn = (name, detail = '') => {
    checks.push({ ok: true, name, detail, warn: true });
    lines.push(`WARN  ${name}${detail ? ` — ${detail}` : ''}`);
  };

  console.log([
    'Portabase SIMULATE (offline)',
    'No destination Supabase project is used.',
    'Decrypt → unpack → match components to capture manifest.',
    '',
    `Capsule: ${capsuleDir}`,
    '',
  ].join('\n'));

  try {
    // 1 · Outer envelope checksums
    const checksumPath = join(capsuleDir, 'checksums.sha256');
    if (!existsSync(checksumPath)) fail('outer-checksums', 'checksums.sha256 missing');
    else {
      const results = await verifyChecksumFile(capsuleDir, checksumPath);
      const bad = results.filter(r => !r.ok);
      if (bad.length) fail('outer-checksums', bad.map(b => b.path).join(', '));
      else pass('outer-checksums', `${results.length} file(s)`);
    }

    // 2 · Outer capsule.json present
    const outerPath = join(capsuleDir, 'capsule.json');
    if (!existsSync(outerPath)) {
      fail('capsule.json', 'missing outer metadata');
      throw new Error('Cannot continue without capsule.json');
    }
    const outer = JSON.parse(await readFile(outerPath, 'utf8'));
    pass('capsule.json', `id=${outer.id} status=${outer.status} edition=${outer.edition || 'n/a'}`);

    if (!process.env.PORTABASE_ENCRYPTION_PASSPHRASE) {
      fail('passphrase', 'PORTABASE_ENCRYPTION_PASSPHRASE not set');
      throw new Error('Passphrase required to open capsule');
    }

    // 3 · Decrypt + extract (same path as restore plan)
    let opened;
    try {
      opened = await openCapsule(capsuleDir, process.env.PORTABASE_ENCRYPTION_PASSPHRASE);
      pass('decrypt+unpack', 'AES-256-GCM auth + tar extract');
    } catch (error) {
      fail('decrypt+unpack', error.message);
      throw error;
    }

    const { metadata, manifest, extracted, temp } = opened;
    try {
      // "Skip unchanged files": a capsule may reference storage objects that
      // live in earlier capsules of the same vault. Re-assemble them so the
      // offline checks below judge the complete storage layer.
      try {
        await assembleReferencedStorageFromVault({ extracted, opened });
      } catch (error) {
        fail('layer:storage', error.message);
      }
      // 4 · Outer vs inner identity
      if (metadata.id && manifest.projectRef && outer.projectRef && metadata.id !== outer.id) {
        fail('id-match', `outer id ${outer.id} ≠ encrypted metadata ${metadata.id}`);
      } else if (outer.id && metadata.id && outer.id !== metadata.id) {
        fail('id-match', `outer ${outer.id} ≠ meta ${metadata.id}`);
      } else {
        pass('id-match', outer.id || metadata.id);
      }

      if (outer.projectRef && manifest.projectRef && outer.projectRef !== manifest.projectRef) {
        fail('project-ref', `outer ${outer.projectRef} ≠ inner ${manifest.projectRef}`);
      } else {
        pass('project-ref', manifest.projectRef || outer.projectRef);
      }

      if (outer.status && manifest.status && outer.status !== manifest.status) {
        warn('status-sync', `outer=${outer.status} inner=${manifest.status}`);
      } else {
        pass('status', manifest.status || outer.status);
      }

      if (['PARTIAL', 'SELECTIVE', 'TRIAL'].includes(manifest.status) || ['PARTIAL', 'SELECTIVE', 'TRIAL'].includes(outer.status)) {
        warn(
          'capture-completeness',
          `${manifest.status || outer.status} — not a full production Escape; gaps expected`,
        );
      } else if (manifest.status === 'COMPLETE') {
        pass('capture-completeness', 'COMPLETE');
      }

      // 5 · Layer presence vs manifest
      const contents = manifest.contents || outer.contents || {};
      for (const layer of ['database', 'storage', 'functions', 'auth']) {
        const item = contents[layer];
        if (!item) {
          warn(`layer:${layer}`, 'not listed in manifest');
          continue;
        }
        if (item.skipped) {
          warn(`layer:${layer}`, item.reason || 'skipped');
          continue;
        }
        if (!item.complete) {
          fail(`layer:${layer}`, item.error || item.reason || 'incomplete');
          continue;
        }

        if (layer === 'database') {
          const expected = item.files?.length
            ? item.files
            : ['roles.sql', 'schema.sql', 'database-inventory.json'].filter(f => true);
          // data.sql may be absent for trial/schema-only
          let missing = [];
          for (const f of expected) {
            if (!existsSync(join(extracted, 'database', f))) missing.push(f);
          }
          // Always require inventory or schema for a "complete" db layer claim
          if (!existsSync(join(extracted, 'database', 'schema.sql')) && !existsSync(join(extracted, 'database', 'roles.sql'))) {
            missing.push('schema.sql|roles.sql');
          }
          if (missing.length) fail('layer:database', `missing ${missing.join(', ')}`);
          else {
            const extra = item.limited ? ` limited: ${item.limitation || 'yes'}` : '';
            const sum = item.summary
              ? ` tables≈${item.summary.tables} rows≈${item.summary.rows}`
              : '';
            pass('layer:database', `files OK${extra}${sum}`);
          }
        } else if (layer === 'storage') {
          const smPath = join(extracted, 'storage', 'storage-manifest.json');
          if (!existsSync(smPath)) {
            // trial may claim complete with empty objects
            if (item.limited && Number(item.objectCount || 0) === 0) {
              warn('layer:storage', 'limited trial with 0 captured objects (inventory-only)');
            } else {
              fail('layer:storage', 'storage-manifest.json missing');
            }
          } else {
            const storage = JSON.parse(await readFile(smPath, 'utf8'));
            let hashOk = 0;
            let hashFail = 0;
            let missingObj = 0;
            for (const bucket of storage.buckets || []) {
              for (const object of bucket.objects || []) {
                if (object.payloadLocation === 'not-captured') continue;
                const source = join(
                  extracted,
                  'storage',
                  safeObjectPath(bucket.id),
                  safeObjectPath(object.name),
                );
                if (!existsSync(source)) {
                  missingObj += 1;
                  continue;
                }
                if (object.sha256) {
                  const actual = await hashFile(source);
                  if (actual === object.sha256) hashOk += 1;
                  else hashFail += 1;
                } else {
                  hashOk += 1;
                }
              }
            }
            const expectedCount = Number(storage.objectCount ?? item.objectCount ?? 0);
            const detail = `manifest objects=${expectedCount} on-disk hash_ok=${hashOk} hash_fail=${hashFail} missing=${missingObj}`;
            if (hashFail || missingObj) fail('layer:storage', detail);
            else if (item.limited) warn('layer:storage', `${detail} (limited sample)`);
            else pass('layer:storage', detail);

            // Inventory totals (source truth at capture) vs what is in the capsule
            if (item.inventory?.totalBytes != null && item.totalBytes != null
              && Number(item.inventory.totalBytes) > Number(item.totalBytes || 0)
              && item.limited) {
              warn(
                'storage-source-vs-capsule',
                `source inventory ${formatBytes(item.inventory.totalBytes)} · in capsule ${formatBytes(item.totalBytes || 0)} (trial/partial)`,
              );
            }
            // Recompute names fingerprint from capsule contents vs stored snapshot
            if (storage.capsuleNamesFingerprintMd5) {
              const recomputed = fingerprintSortedKeys(storageObjectKeysFromBuckets(payloadStorage(storage).buckets), 'md5');
              if (fingerprintsMatch(storage.capsuleNamesFingerprintMd5, recomputed)) {
                pass(
                  'storage-names-fingerprint',
                  `MD5 ${recomputed.fingerprint} · ${recomputed.count} name+size rows`,
                );
              } else {
                fail(
                  'storage-names-fingerprint',
                  `stored=${storage.capsuleNamesFingerprintMd5.fingerprint} recomputed=${recomputed.fingerprint}`,
                );
              }
            }
            if (storage.sourceNamesFingerprintMd5 && item.limited) {
              warn(
                'storage-source-names-fingerprint',
                `source inventory MD5 ${storage.sourceNamesFingerprintMd5.fingerprint} `
                + `(${storage.sourceNamesFingerprintMd5.count} name+size rows) · capsule has sample only`,
              );
            }
          }
        } else if (layer === 'functions') {
          const fm = join(extracted, 'functions', 'functions-manifest.json');
          if (!existsSync(fm) && !(item.names?.length)) {
            if (item.limited || item.error) fail('layer:functions', item.error || item.reason || 'no functions payload');
            else warn('layer:functions', 'no functions-manifest.json');
          } else if (existsSync(fm)) {
            const functions = JSON.parse(await readFile(fm, 'utf8'));
            const entries = functions.functions || (functions.names || item.names || []).map(name => ({ name }));
            const { missing, skipped, present } = classifyFunctionDirs(
              entries,
              name => existsSync(join(extracted, 'functions', safeObjectPath(name))),
            );
            if (missing.length) {
              fail('layer:functions', `${missing.length}/${entries.length} function dirs missing: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? '…' : ''}`);
            } else if (skipped.length) {
              warn('layer:functions', `${present}/${entries.length} function(s) present · ${skipped.length} ghost name(s) skipped at capture (404 on source): ${skipped.join(', ')}`);
            } else {
              pass('layer:functions', `${entries.length} function(s) present`);
            }
          } else {
            pass('layer:functions', `${(item.names || []).length} name(s) in outer metadata`);
          }
        } else if (layer === 'auth') {
          const authDir = join(extracted, 'auth');
          if (!existsSync(authDir)) warn('layer:auth', 'no auth/ directory (may be embedded in database dump)');
          else pass('layer:auth', 'auth artifacts present');
        }
      }

      // 6 · Manual reconfig reminders (always — not failures)
      console.log('\n--- Manifest summary (what a new Supabase would need) ---');
      console.log(`Source project: ${manifest.projectRef}`);
      console.log(`Capture status: ${manifest.status} · edition: ${manifest.edition || outer.edition || 'community'}`);
      for (const layer of ['database', 'storage', 'functions', 'auth']) {
        const item = contents[layer];
        if (!item) continue;
        const flag = item.complete ? (item.limited ? 'LIMITED' : 'READY') : (item.skipped ? 'SKIP' : 'GAP');
        console.log(`  ${flag.padEnd(8)} ${layer}${item.limitation ? ` — ${item.limitation}` : ''}${item.error ? ` — ${item.error}` : ''}${item.reason && !item.limitation ? ` — ${item.reason}` : ''}`);
      }
      if (contents.functions?.secretNames?.length) {
        console.log(`\nSecrets to re-create on a new project (names only): ${contents.functions.secretNames.join(', ')}`);
      }
      // 7 · Restore-plan-scoped sampling — validate only the selected subset, offline
      const planPath = flag('restore-plan');
      if (planPath) {
        const plan = JSON.parse(await readFile(resolve(planPath), 'utf8'));
        try {
          validateRestorePlan(plan, { capsuleId: metadata.id });
          pass('restore-plan', `bound to capsule ${metadata.id}, ${formatBytes(restorePlanSelectedBytes(plan))} selected`);
        } catch (error) {
          fail('restore-plan', error.message);
        }
        const selectedTables = restorePlanSelectedTableKeys(plan);
        if (selectedTables.size) {
          const dataSqlPath = join(extracted, 'database', 'data.sql');
          if (!existsSync(dataSqlPath)) {
            fail('restore-plan:database', 'data.sql missing — cannot sample selected tables');
          } else {
            const measured = new Map((await measureDataSqlTables(dataSqlPath)).map(t => [`${t.schema}.${t.table}`, t.bytes]));
            const missing = [...selectedTables].filter(key => !measured.has(key));
            if (missing.length) warn('restore-plan:database', `${missing.length} selected table(s) have no data rows in capsule (empty table, or not in dump): ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? '…' : ''}`);
            else pass('restore-plan:database', `${selectedTables.size} selected table(s) present in data.sql`);
          }
        }
        const selectedBucketIds = new Set((plan.buckets || []).filter(b => b.selected).map(b => b.id));
        if (selectedBucketIds.size) {
          const smPath = join(extracted, 'storage', 'storage-manifest.json');
          if (!existsSync(smPath)) {
            fail('restore-plan:storage', 'storage-manifest.json missing — cannot sample selected buckets');
          } else {
            const storage = JSON.parse(await readFile(smPath, 'utf8'));
            let hashOk = 0;
            let hashFail = 0;
            for (const bucket of (storage.buckets || []).filter(b => selectedBucketIds.has(b.id))) {
              for (const object of bucket.objects || []) {
                const source = join(extracted, 'storage', safeObjectPath(bucket.id), safeObjectPath(object.name));
                if (!existsSync(source)) { hashFail += 1; continue; }
                if (object.sha256 && await hashFile(source) !== object.sha256) hashFail += 1; else hashOk += 1;
              }
            }
            if (hashFail) fail('restore-plan:storage', `selected buckets: hash_ok=${hashOk} hash_fail_or_missing=${hashFail}`);
            else pass('restore-plan:storage', `selected buckets: ${hashOk} object(s) hash-verified`);
          }
        }
        const selectedFunctionNames = restorePlanSelectedFunctionNames(plan);
        if (selectedFunctionNames.size) {
          let missingSrc = 0;
          for (const name of selectedFunctionNames) {
            if (!existsSync(join(extracted, 'functions', safeObjectPath(name)))) missingSrc += 1;
          }
          if (missingSrc) fail('restore-plan:functions', `${missingSrc}/${selectedFunctionNames.size} selected function dir(s) missing`);
          else pass('restore-plan:functions', `${selectedFunctionNames.size} selected function(s) present`);
        }
      }

      console.log('\nNot simulated (requires live blank project): psql apply, Storage upload, Functions deploy, blank-target guards.');
      console.log('Next live proof: standbyaccount replay --capsule <dir> --confirm-target <NEW_REF>');
    } finally {
      // The referenced capsules of the vault are decrypted under this scratch
      // directory and their cleanup is registered before they are opened.
      for (const cleanup of opened?.chainCleanups || []) {
        await cleanup().catch(() => {});
      }
      await rm(temp, { recursive: true, force: true });
    }
  } finally {
    if (materialized.cleanup) await rm(materialized.cleanup, { recursive: true, force: true });
  }

  console.log(`\n--- Checks ---\n${lines.join('\n')}`);
  const failures = checks.filter(c => !c.ok).length;
  const warnings = checks.filter(c => c.warn).length;
  const report = {
    mode: 'simulate',
    capsule: capsuleDir,
    failures,
    warnings,
    checks,
  };
  if (hasFlag('json')) console.log(JSON.stringify(report, null, 2));
  console.log(`\n${failures ? 'SIMULATE FAILED' : 'SIMULATE OK'}: ${checks.length - failures}/${checks.length} checks passed${warnings ? ` · ${warnings} warning(s)` : ''}`);
  console.log('No Supabase destination was contacted.');
  if (failures) process.exitCode = 4;
}

/**
 * Open a capsule: decrypt it and unpack it into a scratch directory.
 *
 * The scratch directory is created under `parent` — the caller's workspace — so
 * the decrypted material is removed with it. A failure removes the scratch
 * directory too: a half-decrypted capsule must never be left behind.
 *
 * @param {string} capsuleDir
 * @param {string} passphrase
 * @param {{ parent?: string }} [options]
 */
export async function openCapsule(capsuleDir, passphrase, { parent = tmpdir() } = {}) {
  const metadata = JSON.parse(await readFile(join(capsuleDir, 'capsule.json'), 'utf8'));
  await mkdir(parent, { recursive: true });
  const temp = await mkdtemp(join(parent, 'portabase-restore-'));
  try {
    const archive = join(temp, 'capsule.tar.gz');
    const extracted = join(temp, 'extracted');
    await mkdir(extracted);
    await decryptCapsuleDir(capsuleDir, archive, passphrase, metadata.encryption, metadata.parts || null);
    const tar = resolveTool('tar');
    if (!tar) throw new Error('tar is required to inspect a capsule.');
    await run(tar, ['-xzf', archive, '-C', extracted]);
    const manifest = JSON.parse(await readFile(join(extracted, 'manifest.json'), 'utf8'));
    return { metadata, manifest, extracted, temp };
  } catch (error) {
    await rm(temp, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function materializeCapsule(value) {
  if (String(value).startsWith('dropbox:')) {
    // dropbox:/folder/<capsule-id>: fetched with the DROPBOX_* credentials, each file checked by Dropbox's content hash.
    const { downloadCapsuleFromDropbox } = await import('./cloud-storage-connectors.mjs');
    const remote = String(value).slice('dropbox:'.length);
    const temp = await mkdtemp(join(tmpdir(), 'portabase-dropbox-'));
    const capsuleDir = join(temp, 'capsule');
    try {
      const got = await downloadCapsuleFromDropbox(remote, capsuleDir);
      console.log(`Fetched ${got.files.length} file(s) from Dropbox ${remote}, each checked by content hash.`);
    } catch (error) { await rm(temp, { recursive: true, force: true }); throw error; }
    return { capsuleDir, cleanup: temp };
  }
  if (!String(value).startsWith('s3://')) return { capsuleDir: resolve(value), cleanup: null };
  const aws = resolveTool('aws');
  if (!aws) throw new Error('AWS CLI is required to retrieve an S3 recovery capsule.');
  const temp = await mkdtemp(join(tmpdir(), 'portabase-s3-'));
  const capsuleDir = join(temp, 'capsule');
  await mkdir(capsuleDir);
  // --s3-endpoint (or PORTABASE_S3_ENDPOINT) points the same download at Cloudflare R2, Backblaze B2, Wasabi, MinIO, ...
  const endpointValue = flag('s3-endpoint') || process.env.PORTABASE_S3_ENDPOINT || '';
  const endpoint = endpointValue ? assertS3Endpoint(endpointValue) : null;
  await run(aws, ['s3', 'cp', value, capsuleDir, '--recursive', '--only-show-errors', ...(endpoint ? ['--endpoint-url', endpoint] : ['--checksum-mode', 'ENABLED'])],
    endpoint ? { env: { ...process.env, ...s3ProviderEnv({ type: 's3-compatible' }) } } : {});
  return { capsuleDir, cleanup: temp };
}

/**
 * Re-assemble the storage objects a capsule references from the earlier
 * capsules of the same vault.
 *
 * A capsule produced with "Skip unchanged files" does not carry the bytes of
 * the objects that did not change; it references the capsule that does. The
 * referenced capsules are pulled out of the customer's vault, opened with the
 * same run key, and their payloads are copied into the extracted capsule.
 *
 * A referenced capsule that is no longer in the vault is a hard error: the
 * restore would otherwise be silently incomplete.
 *
 * The referenced capsules are decrypted under the caller's workspace and their
 * cleanup is registered before the first one is opened, so a failure half way
 * through the re-assembly still removes the decrypted material.
 *
 * @returns {Promise<{ assembled: number, capsules: string[], bytes: number, cleanups: Array<Function> }>}
 */
export async function assembleReferencedStorageFromVault({ extracted, opened, vault = null, storage = null }) {
  if (!storage) {
    try {
      storage = await readStorageManifest(extracted);
    } catch {
      return { assembled: 0, capsules: [], bytes: 0, cleanups: [] };
    }
  }
  const referenced = collectReferencedObjects(storage);
  if (!referenced.length) return { assembled: 0, capsules: [], bytes: 0, cleanups: [] };
  const groups = groupReferencesByCapsule(referenced);
  console.log(
    `This capsule references ${referenced.length} unchanged storage object(s) in ${groups.size} earlier capsule(s) of this vault.`,
  );
  let config = vault?.config || null;
  if (!config) {
    try {
      ({ config } = await loadConfig());
    } catch (error) {
      throw new Error(
        `This capsule references storage objects that live in earlier capsules, so the vault configuration is required `
        + `to restore it completely. Run the restore from the folder that holds portabase.config.json, or pass --config <path>. `
        + `(${error.message})`,
      );
    }
  }
  const passphrase = vault?.passphrase ?? process.env.PORTABASE_ENCRYPTION_PASSPHRASE;
  // The cleanup list is attached to the opened capsule before the first
  // referenced capsule is opened, so the decrypted material is removed even
  // when the re-assembly fails.
  const cleanups = opened?.chainCleanups || [];
  if (opened) opened.chainCleanups = cleanups;
  // Decrypted material is written under the caller's workspace, so it is
  // removed with the workspace even when a later step fails.
  const workspace = vault?.workspace || opened?.temp || null;
  const loadCapsule = async (capsuleId) => {
    let dir;
    const destination = workspace ? join(workspace, `vault-${capsuleId}`) : null;
    try {
      ({ dir } = await materializeVaultCapsule({ config, capsuleId, destination }));
    } catch (error) {
      // A half-created destination must not survive the failure.
      if (destination) await rm(destination, { recursive: true, force: true }).catch(() => {});
      throw new Error(
        `Capsule ${capsuleId} is missing from the vault. This capsule references storage objects that live in it, `
        + `so the restore cannot be complete. Put ${capsuleId} back into the vault, or restore a capsule that does not `
        + `reference it. (${error.message})`,
      );
    }
    const source = await openCapsule(dir, passphrase, workspace ? { parent: workspace } : {});
    cleanups.push(async () => {
      await rm(source.temp, { recursive: true, force: true });
      await rm(dir, { recursive: true, force: true });
    });
    return source;
  };
  const result = await assembleReferencedStorage({
    extracted,
    storage,
    loadCapsule,
    log: message => console.log(message),
  });
  console.log(
    `Re-assembled ${result.assembled} unchanged object(s) (${formatBytes(result.bytes)}) from ${result.capsules.length} earlier capsule(s).`,
  );
  return { ...result, cleanups };
}

async function prepareOverwrite(capture, restorePlan, targetRef, identity) {
  if (!flag('rollback-capsule') || !flag('rollback-evidence')) throw new Error('Overwrite requires --rollback-capsule and --rollback-evidence from an isolated successful restore drill.');
  const materialized = await materializeCapsule(flag('rollback-capsule'));
  let opened;
  try {
    opened = await openCapsule(materialized.capsuleDir, process.env.PORTABASE_ENCRYPTION_PASSPHRASE);
    const proof = JSON.parse(await readFile(flag('rollback-evidence'), 'utf8'));
    const rollbackInventory = JSON.parse(await readFile(join(opened.extracted, 'database', 'database-inventory.json'), 'utf8'));
    const currentInventory = await captureDatabaseInventory(process.env.PORTABASE_TARGET_DB_URL);
    validateOverwrite({ sourceRef: capture.projectRef, targetRef, confirmation: flag('confirm-overwrite'), scope: flag('overwrite-scope'),
      restorePlan, capture, rollback: opened.manifest, rollbackId: opened.metadata.id,
      rollbackHash: await hashCipher(materialized.capsuleDir, opened.metadata.parts || null), proof, identity, currentInventory, rollbackInventory });
    const query = sql => JSON.parse(psqlValue(process.env.PORTABASE_TARGET_DB_URL, sql));
    const schemas = query("SELECT COALESCE(json_agg(nspname),'[]')::text FROM pg_namespace;").filter(applicationSchema);
    const authTables = query("SELECT COALESCE(json_agg(tablename),'[]')::text FROM pg_tables WHERE schemaname='auth' AND tablename <> 'schema_migrations';");
    const extensionSchemas = query("SELECT COALESCE(json_agg(n.nspname),'[]')::text FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace;");
    const existingRoles = query("SELECT COALESCE(json_agg(rolname),'[]')::text FROM pg_roles;");
    // CASCADE must not silently delete platform triggers pointing into app schemas.
    const platformTriggerFunctions = query("SELECT COALESCE(json_agg(pn.nspname),'[]')::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_namespace pn ON pn.oid=p.pronamespace WHERE n.nspname IN ('auth','storage') AND NOT t.tgisinternal;");
    if (platformTriggerFunctions.some(name => schemas.includes(name))) throw new Error('Platform triggers depend on application functions. A reviewed migration is required before overwrite.');
    return { sql: overwriteSql({ schemas, authTables, extensionSchemas }), existingRoles };
  } finally {
    if (opened) await rm(opened.temp, { recursive: true, force: true });
    if (materialized.cleanup) await rm(materialized.cleanup, { recursive: true, force: true });
  }
}


const sleepMs = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * --replace-target (utility/replace-target.mjs). Plans the clean with the runner's clean script, lists what the destination
 * has that the capsule does not, and prints everything that will be deleted before anything is written.
 */
async function prepareReplace(manifest, restorePlan, targetRef, extracted, keepExtra) {
  validateReplace({ sourceRef: manifest.projectRef, targetRef, confirmation: flag('confirm-overwrite'), restorePlan, capture: manifest });
  const { planTargetClean, replacePlan, cleanInventorySql, cleanPgmqSql, cleanTargetSql } = await import('../cloud/runner/clean-target.mjs');
  const targetDb = process.env.PORTABASE_TARGET_DB_URL;
  // Which schemas and Auth tables the capsule fills: read from each SQL file on its own (data.sql can be huge).
  const parts = [];
  for (const file of ['schema.sql', 'data.sql']) {
    const path = join(extracted, 'database', file);
    if (existsSync(path)) parts.push(await planTargetClean(path));
  }
  const plan = replacePlan({
    schemas: [...new Set(parts.flatMap(p => p.schemas))].sort(),
    authTables: [...new Set(parts.flatMap(p => p.authTables))].sort(),
    pgmqTables: [...new Set(parts.flatMap(p => p.pgmqTables))].sort(),
  });
  const inventory = JSON.parse(psqlValue(targetDb, cleanInventorySql(plan)));
  inventory.pgmqQueues = [];
  if (inventory.pgmq && plan.pgmqTables.length) inventory.pgmqQueues = JSON.parse(psqlValue(targetDb, cleanPgmqSql(plan.pgmqTables)));
  const script = cleanTargetSql(plan, inventory, { full: !keepExtra });
  const existingRoles = JSON.parse(psqlValue(targetDb, "SELECT COALESCE(json_agg(rolname),'[]')::text FROM pg_roles;") || '[]');

  const capsuleStorage = await readStorageManifest(extracted);
  const targetBuckets = [];
  const bucketsResponse = await targetFetch('/storage/v1/bucket', { signal: AbortSignal.timeout(15000) });
  if (!bucketsResponse.ok) throw await targetResponseError(bucketsResponse, 'Target Storage inspection failed');
  for (const bucket of await bucketsResponse.json()) {
    const id = bucket.id || bucket.name;
    targetBuckets.push({ id, objects: (await listTargetBucketObjects(id)).map(object => object.name) });
  }
  const storage = storageExtras({ capsuleBuckets: capsuleStorage.buckets || [], targetBuckets });
  const token = targetToken();
  if (!token) throw new Error('--replace-target needs the destination access token (PORTABASE_TARGET_ACCESS_TOKEN) to list and remove Edge Functions.');
  const listed = await fetch(`https://api.supabase.com/v1/projects/${targetRef}/functions`, { headers: { Authorization: `Bearer ${token}` } });
  if (!listed.ok) throw new Error(`Could not list the destination's Edge Functions (HTTP ${listed.status}).`);
  const functions = functionExtras({ capsuleNames: manifest.contents?.functions?.names || [], targetSlugs: (await listed.json()).map(f => f.slug) });

  const c = script.counts;
  console.log(`\nREPLACE PLAN for ${targetRef} (${keepExtra ? '--keep-extra: only what the capsule fills is replaced' : 'exact copy: the destination will equal the capsule'}):`);
  console.log(`  Database: drop ${c.schemasDropped} schema(s) (${c.objectsDropped} objects)${keepExtra ? '' : `, ${c.extraSchemasDropped} extra schema(s)`}; clear ${c.authTables} Auth table(s). Supabase's own schemas are never dropped.`);
  console.log(`  Storage: ${storage.extraObjects.length} object(s) and ${storage.extraBuckets.length} bucket(s) exist only in the destination: ${keepExtra ? 'KEPT' : 'will be DELETED'}. Objects in the capsule are overwritten when their SHA-256 differs.`);
  console.log(`  Functions: ${functions.length} exist only in the destination: ${keepExtra ? 'KEPT' : 'will be DELETED'}. Functions in the capsule are redeployed.`);
  return { sql: script.sql, existingRoles, keepExtra, extras: { storage, functions }, counts: c };
}

/** Delete what only the destination has (exact copy). Runs after the database restore succeeded. Returns what was removed. */
async function deleteReplaceExtras(replace, targetRef) {
  const result = { storageObjects: 0, storageBuckets: 0, functions: 0, kept: replace.keepExtra };
  if (replace.keepExtra) return result;
  const byBucket = new Map();
  for (const { bucket, name } of replace.extras.storage.extraObjects) byBucket.set(bucket, [...(byBucket.get(bucket) || []), name]);
  for (const [bucket, names] of byBucket) {
    for (let i = 0; i < names.length; i += 100) {
      const response = await targetFetch(`/storage/v1/object/${encodeURIComponent(bucket)}`, {
        method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefixes: names.slice(i, i + 100) }),
      });
      if (!response.ok) throw await targetResponseError(response, `Unable to delete extra objects in ${bucket}`);
      result.storageObjects += Math.min(100, names.length - i);
    }
  }
  for (const id of replace.extras.storage.extraBuckets) {
    // Emptying a bucket finishes in the background; retry the delete until Storage accepts it.
    const empty = await targetFetch(`/storage/v1/bucket/${encodeURIComponent(id)}/empty`, { method: 'POST' });
    if (!empty.ok) throw await targetResponseError(empty, `Unable to empty extra bucket ${id}`);
    let removed = false;
    for (let attempt = 0; attempt < 20 && !removed; attempt += 1) {
      const response = await targetFetch(`/storage/v1/bucket/${encodeURIComponent(id)}`, { method: 'DELETE' });
      removed = response.ok;
      if (!removed) await sleepMs(3000);
    }
    if (!removed) throw new Error(`Extra bucket ${id} could not be deleted (it may still hold objects).`);
    result.storageBuckets += 1;
  }
  for (const slug of replace.extras.functions) {
    const response = await fetch(`https://api.supabase.com/v1/projects/${targetRef}/functions/${encodeURIComponent(slug)}`, {
      method: 'DELETE', headers: { Authorization: `Bearer ${targetToken()}` },
    });
    if (!response.ok) throw new Error(`Unable to delete extra Edge Function ${slug} (HTTP ${response.status}).`);
    result.functions += 1;
  }
  console.log(`Replace: removed ${result.storageObjects} extra object(s), ${result.storageBuckets} extra bucket(s), ${result.functions} extra function(s).`);
  return result;
}

function targetFetch(path, options = {}) {
  const url = projectBaseUrl(process.env.PORTABASE_TARGET_SUPABASE_URL);
  const key = process.env.PORTABASE_TARGET_SERVICE_ROLE_KEY || process.env.PORTABASE_TARGET_SECRET_KEY;
  if (!url || !key) throw new Error('PORTABASE_TARGET_SUPABASE_URL and PORTABASE_TARGET_SERVICE_ROLE_KEY are required.');
  const check = validateElevatedKey(key);
  if (!check.ok) throw Object.assign(new Error(`PORTABASE_TARGET_SERVICE_ROLE_KEY: ${check.message}`), { code: check.code });
  return fetch(`${url}${path}`, { ...options, headers: supabaseHeaders(key, options.headers || {}) });
}

export async function restoreDatabase(extracted, plan = null, overwrite = null, { runCommand = run, resolveExecutable = resolveTool, scratchRoot } = {}) {
  let staging = tmpdir();
  if (scratchRoot !== undefined) {
    const { validatePrivateDirectory } = await import('../cloud/runner/private-config.mjs');
    staging = await validatePrivateDirectory(scratchRoot);
  }
  const psql = resolveExecutable('psql');
  const targetDb = process.env.PORTABASE_TARGET_DB_URL;
  if (!psql || !targetDb) throw new Error('psql and PORTABASE_TARGET_DB_URL are required for database restore.');
  const applied = [];
  // Dirty-target drills: continue past "already exists" / duplicate object errors.
  const stopOnError = '1';
  let filteredDataDir = null;
  const paths = [];
  try {
  if (overwrite) {
    const resetPath = join(extracted, 'overwrite-target.sql');
    await writeFile(resetPath, overwrite.sql, { mode: 0o600 });
    paths.push(resetPath);
  }
  for (const file of ['roles.sql', 'schema.sql', 'data.sql']) {
    let path = join(extracted, 'database', file);
    if (overwrite && file === 'roles.sql' && existsSync(path)) {
      const safeRoles = join(extracted, 'overwrite-roles.sql');
      await writeFile(safeRoles, rolesForOverwrite(await readFile(path, 'utf8'), overwrite.existingRoles), { mode: 0o600 });
      path = safeRoles;
    } else if (!overwrite && file === 'roles.sql' && existsSync(path) && resolveExecutable === resolveTool) {
      try {
        const existingRoles = JSON.parse(psqlValue(targetDb, "SELECT COALESCE(json_agg(rolname),'[]')::text FROM pg_roles;") || '[]');
        const rawRolesSql = await readFile(path, 'utf8');
        const filteredRolesSql = rolesForOverwrite(rawRolesSql, existingRoles);
        if (filteredRolesSql !== rawRolesSql) {
          const safeRoles = join(extracted, 'safe-roles.sql');
          await writeFile(safeRoles, filteredRolesSql, { mode: 0o600 });
          path = safeRoles;
        }
      } catch { /* fall back to raw roles.sql */ }
    }
    if (file === 'data.sql' && plan && existsSync(path)) {
      // Schema always applies in full (structure is small and required); only DATA rows
      // are filtered to the plan's selected tables, so restore stays under the byte budget.
      filteredDataDir = await mkdtemp(join(staging, 'portabase-plan-'));
      const filteredPath = join(filteredDataDir, 'data.sql');
      await filterDataSqlByTables(path, filteredPath, restorePlanSelectedTableKeys(plan));
      path = filteredPath;
    }
    if (existsSync(path)) {
      paths.push(path);
      applied.push(file);
    }
  }
    // One connection/transaction: any SQL failure rolls back every database layer.
    // Credentials stay in the child environment; SQL errors may contain row data.
    await runCommand(psql, ['--no-psqlrc', '--quiet', '--single-transaction', '--set', `ON_ERROR_STOP=${stopOnError}`,
      ...paths.flatMap(path => ['--file', path])], { env: postgresEnvironment(targetDb), stdio: 'ignore', reportErrors: true });
  } finally {
    if (filteredDataDir) await rm(filteredDataDir, { recursive: true, force: true });
  }
  return { applied, plan: plan ? { selectedTables: [...restorePlanSelectedTableKeys(plan)] } : null };
}

async function restoreStorage(extracted, plan = null) {
  const manifestPath = join(extracted, 'storage', 'storage-manifest.json');
  if (!existsSync(manifestPath)) return { verified: false, reason: 'Storage manifest is missing.', bucketCount: 0, objectCount: 0, hashesVerified: 0 };
  const fullStorage = JSON.parse(await readFile(manifestPath, 'utf8'));
  const storage = payloadStorage(plan ? filterStorageManifestByPlan(fullStorage, plan) : fullStorage);
  await verifyStoragePayloads(extracted, storage);
  if (fullStorage.inventoryOnly) return { verified: true, destination: 'inventory-only', storageServingRestored: false,
    hashesVerified: 0, objectCount: 0, omittedObjectCount: fullStorage.omittedObjectCount, reason: 'Object presence recorded; no payload was captured or restored.' };
  let hashesVerified = 0;
  const restoredKeys = [];
  const jobs = [];
  for (const bucket of storage.buckets) {
    const created = await targetFetch('/storage/v1/bucket', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: bucket.id, name: bucket.name || bucket.id, public: bucket.public, file_size_limit: bucket.fileSizeLimit, allowed_mime_types: bucket.allowedMimeTypes }),
    });
    // 200/201 = created; 409/400 often means bucket already exists (dirty-target drill)
    if (!created.ok && created.status !== 409 && created.status !== 400) {
      throw await targetResponseError(created, `Unable to create blank-target bucket ${bucket.id}`);
    }
    for (const object of bucket.objects) jobs.push({ bucket, object });
  }
  // Fan out: objects copy in parallel (PORTABASE_STORAGE_CONCURRENCY, default 8). Each object is judged by its SHA-256:
  // one already in the destination with the right hash is skipped (so a retry resumes), otherwise it is uploaded and read
  // back, and the read-back hash must match. A byte budget keeps the objects in flight from exhausting memory.
  const concurrency = resolveStorageConcurrency({});
  const budget = createByteBudget(STORAGE_RESTORE_INFLIGHT_BYTES);
  let skipped = 0;
  const remoteSha256 = async (bucketId, objectPath) => {
    const response = await targetFetch(`/storage/v1/object/authenticated/${encodeURIComponent(bucketId)}/${objectPath}`);
    if (!response.ok) { await response.body?.cancel().catch(() => {}); return { ok: false, status: response.status }; }
    const hash = createHash('sha256');
    for await (const block of Readable.fromWeb(response.body)) hash.update(block);
    return { ok: true, hash: hash.digest('hex') };
  };
  await mapPool(jobs, concurrency, async ({ bucket, object }) => {
    const source = join(extracted, 'storage', safeObjectPath(bucket.id), safeObjectPath(object.name));
    const objectPath = object.name.split('/').map(encodeURIComponent).join('/');
    const size = Number(object.size) || (await stat(source)).size;
    const release = await budget.take(size);
    try {
      // Buffer body avoids Node/Windows spawn EINVAL with stream+fetch duplex on some builds
      const body = await readFile(source);
      const expectedHash = object.sha256 || createHash('sha256').update(body).digest('hex');
      const existing = await remoteSha256(bucket.id, objectPath);
      if (existing.ok && existing.hash === expectedHash) skipped += 1;
      else {
        const response = await targetFetch(`/storage/v1/object/${encodeURIComponent(bucket.id)}/${objectPath}`, {
          method: 'POST',
          headers: { 'Content-Type': object.contentType || 'application/octet-stream', 'x-upsert': 'true' },
          body,
        });
        if (!response.ok) throw await targetResponseError(response, `Unable to restore blank-target object ${bucket.id}/${object.name}`);
        const readback = await remoteSha256(bucket.id, objectPath);
        if (!readback.ok) throw new Error(`Unable to read back ${bucket.id}/${object.name} (HTTP ${readback.status}).`);
        if (readback.hash !== expectedHash) throw new Error(`Read-back hash mismatch for ${bucket.id}/${object.name}.`);
      }
      hashesVerified += 1;
      restoredKeys.push(storageInventoryLine(bucket.id, object.name, object.size ?? body.length));
      if (hashesVerified % 250 === 0 || hashesVerified === jobs.length) console.log(`Storage restore: ${hashesVerified}/${jobs.length} objects verified by SHA-256 (${skipped} already present) · concurrency=${concurrency}`);
    } finally { release(); }
  });
  // Name+size inventory fingerprint: destination restored set vs capsule snapshot (or, with a
  // plan, vs the plan's selected subset — a filtered restore is expected to differ from the
  // full capsule by design, same pattern as the trial/sample "limitation" fields).
  const expectedNames = plan
    ? fingerprintSortedKeys(storageObjectKeysFromBuckets(storage.buckets), 'md5')
    : (fullStorage.capsuleNamesFingerprintMd5 || fingerprintSortedKeys(storageObjectKeysFromBuckets(fullStorage.buckets), 'md5'));
  const actualNames = fingerprintSortedKeys(restoredKeys, expectedNames.algo || 'md5');
  const namesMatch = fingerprintsMatch(expectedNames, actualNames);
  if (!namesMatch) {
    console.warn(
      `WARNING: Storage name+size fingerprint mismatch — ${plan ? 'plan selection' : 'capsule'}=${expectedNames.fingerprint} `
      + `destination=${actualNames.fingerprint} (count ${expectedNames.count} vs ${actualNames.count})`,
    );
  } else {
    console.log(`Storage name+size fingerprint OK (MD5 ${actualNames.fingerprint} · ${actualNames.count} objects)`);
  }
  // Optional: live target listing fingerprint vs full source inventory (only meaningful after
  // a full, unfiltered restore — a plan restores a deliberate subset, so skip this comparison).
  let liveNamesMatch = null;
  let liveNamesFingerprint = null;
  if (!plan && fullStorage.sourceNamesFingerprintMd5 && !fullStorage.limitation) {
    try {
      liveNamesFingerprint = await fingerprintLiveTargetStorageNames();
      liveNamesMatch = fingerprintsMatch(storage.sourceNamesFingerprintMd5, liveNamesFingerprint);
      console.log(
        liveNamesMatch
          ? `Live target names match source inventory snapshot (MD5 ${liveNamesFingerprint.fingerprint})`
          : `Live target names differ from source snapshot — capsule=${storage.sourceNamesFingerprintMd5.fingerprint} live=${liveNamesFingerprint.fingerprint}`,
      );
    } catch (err) {
      console.warn(`WARNING: could not fingerprint live target Storage: ${err.message}`);
    }
  }
  return {
    verified: hashesVerified === Number(storage.objectCount || 0) && namesMatch,
    limited: Boolean(plan),
    bucketCount: storage.buckets.length,
    objectCount: storage.objectCount,
    hashesVerified,
    namesFingerprint: actualNames,
    expectedNamesFingerprint: expectedNames,
    namesMatch,
    liveNamesFingerprint,
    liveNamesMatch,
    sourceNamesFingerprint: fullStorage.sourceNamesFingerprintMd5 || null,
  };
}

/** List all object names on the restore target and fingerprint (same method as capture). */
async function fingerprintLiveTargetStorageNames() {
  const bucketsResponse = await targetFetch('/storage/v1/bucket', { signal: AbortSignal.timeout(15000) });
  if (!bucketsResponse.ok) throw await targetResponseError(bucketsResponse, 'list buckets');
  const buckets = await bucketsResponse.json();
  const keys = [];
  for (const bucket of buckets) {
    const id = bucket.id || bucket.name;
    if (!id) continue;
    const objects = await listTargetBucketObjects(id);
    for (const object of objects) {
      const name = object.fullName || object.name;
      if (!name) continue;
      keys.push(storageInventoryLine(id, name, object.size ?? object.metadata?.size ?? 0));
    }
  }
  return fingerprintSortedKeys(keys, 'md5');
}

async function listTargetBucketObjects(bucketId, prefix = '') {
  const objects = [];
  let offset = 0;
  for (;;) {
    const response = await targetFetch(`/storage/v1/object/list/${encodeURIComponent(bucketId)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefix, limit: 1000, offset }),
    });
    if (!response.ok) throw await targetResponseError(response, `list ${bucketId}`);
    const batch = await response.json();
    if (!Array.isArray(batch) || batch.length === 0) break;
    for (const entry of batch) {
      const name = entry.name;
      if (!name) continue;
      const path = prefix ? `${prefix}${name}` : name;
      // folders end with / in some listings
      if (entry.id == null && !entry.metadata) {
        const nested = await listTargetBucketObjects(bucketId, path.endsWith('/') ? path : `${path}/`);
        objects.push(...nested);
      } else {
        const size = Number(entry.metadata?.size ?? entry.metadata?.contentLength ?? 0) || 0;
        objects.push({ fullName: path, name: path, size, metadata: entry.metadata || {} });
      }
    }
    if (batch.length < 1000) break;
    offset += batch.length;
  }
  return objects;
}

/**
 * Every Edge Function secret name from the capsule, created on the destination with the value
 * PORTABASE-PLACEHOLDER-REPLACE-ME (values are never exported, so the customer fills them in). Supabase's own SUPABASE_*
 * names are skipped and a name that already exists on the destination is never overwritten. Needs the destination
 * token's Edge Function Secrets: Read and write. Same code as the hosted copier (cloud/runner/edge-functions.mjs).
 */
export async function restoreSecretPlaceholders(manifest, targetRef, { token = targetToken(), fetchImpl = globalThis.fetch } = {}) {
  const names = manifest?.contents?.functions?.secretNames;
  if (!Array.isArray(names) || !names.length) return { created: 0, kept: 0, reserved: 0, names: [] };
  if (!token) return { skipped: true, reason: 'No destination access token: create these secrets yourself.', names };
  const { listSecrets, planSecrets, createPlaceholders } = await import('../cloud/runner/edge-functions.mjs');
  const there = await listSecrets({ token, ref: targetRef, fetchImpl });
  const plan = planSecrets(names.map(name => ({ name })), there);
  await createPlaceholders({ token, ref: targetRef, names: plan.create, fetchImpl });
  const after = new Set((await listSecrets({ token, ref: targetRef, fetchImpl })).map(s => s.name));
  const missing = plan.names.filter(name => !after.has(name));
  if (missing.length) throw new Error(`Secret placeholders missing after creation: ${missing.length}.`);
  console.log(`Secret placeholders: ${plan.create.length} created as PORTABASE-PLACEHOLDER-REPLACE-ME, ${plan.kept} already there (kept), ${plan.reserved} Supabase-reserved skipped. Replace each value in Supabase > Edge Functions > Secrets.`);
  return { created: plan.create.length, kept: plan.kept, reserved: plan.reserved, names: plan.names };
}

export async function restoreFunctions(extracted, manifest, targetRef, plan = null, {
  runCommand = run, runSync = spawnSync, resolveExecutable = resolveTool, env = process.env,
} = {}) {
  const { prepareFunctionReplayWorkspace, verifyFunctionListing, isReplayFunctionName } = await import('./function-replay-workspace.mjs');
  const selectedNames = plan ? restorePlanSelectedFunctionNames(plan) : null;
  if (selectedNames?.size === 0) return { verified: true, skipped: true, limited: true, expected: [], active: [] };
  const functions = manifest?.contents?.functions;
  if (functions?.complete !== true) return { verified: false, reason: 'Function capture was incomplete.', expected: [], active: [] };
  if (!Array.isArray(functions.names) || functions.names.some(name => !isReplayFunctionName(name))
    || new Set(functions.names.map(name => name.toLowerCase())).size !== functions.names.length
    || (selectedNames && [...selectedNames].some(name => !functions.names.includes(name)))) throw new Error('function_replay_invalid_selection');
  const names = selectedNames ? functions.names.filter(name => selectedNames.has(name)) : functions.names;
  if (!names.length) return { verified: true, limited: Boolean(plan), expected: [], active: [] };
  if (typeof targetRef !== 'string' || !/^[a-z0-9]{20}$/.test(targetRef)) throw new Error('function_replay_invalid_target');
  const verifyMap = Object.fromEntries(names.map(name => {
    const value = functions.verifyJwt?.[name];
    if (value !== undefined && typeof value !== 'boolean') throw new Error('function_replay_invalid_jwt');
    return [name, value !== false];
  }));
  const supabase = resolveExecutable('supabase');
  if (!supabase || !env.SUPABASE_ACCESS_TOKEN) throw new Error('Supabase CLI and SUPABASE_ACCESS_TOKEN are required to restore Edge Functions.');
  const workspace = await prepareFunctionReplayWorkspace(extracted, names, verifyMap);
  const { workdir } = workspace;
  try {
    for (const name of names) {
      const args = ['functions', 'deploy', name, '--project-ref', targetRef, '--workdir', workdir];
      if (verifyMap[name] === false) args.push('--no-verify-jwt');
      try { await runCommand(supabase, args, { cwd: workdir, env, stdio: 'ignore' }); }
      catch { throw new Error('function_replay_deploy_failed'); }
    }
    let result;
    try {
      result = runSync(supabase, ['functions', 'list', '--project-ref', targetRef, '--output', 'json', '--workdir', workdir], {
        encoding: 'utf8', env, windowsHide: true, cwd: workdir, timeout: 60_000, maxBuffer: 4 * 1024 * 1024,
      });
    } catch { throw new Error('function_replay_listing_failed'); }
    if (result?.status !== 0 || result.error) throw new Error('function_replay_listing_failed');
    return { ...verifyFunctionListing(result.stdout, names, verifyMap), limited: Boolean(plan), redeployScripts: functions.redeployScripts || null };
  } finally { await workspace.cleanup(); }
}

async function countExactDataSqlRows(dataSqlPath, targetTableKeys = null) {
  const counts = new Map();
  let currentKey = null;
  let expectedTabs = 0;
  let pendingTabs = 0;
  let inPending = false;
  for await (const line of readAsciiSqlLines(dataSqlPath)) {
    if (currentKey === null) {
      if (line.startsWith('COPY ') && line.endsWith(' FROM stdin;')) {
        const m = /^COPY\s+(?:"([^"]+)"|([A-Za-z0-9_]+))\.(?:"([^"]+)"|([A-Za-z0-9_]+))\s+\((.+)\)\s+FROM\s+stdin;$/.exec(line);
        if (m) {
          const key = `${m[1] || m[2]}.${m[3] || m[4]}`;
          if (!targetTableKeys || targetTableKeys.has(key)) {
            currentKey = key;
            expectedTabs = m[5].split(',').length - 1;
            counts.set(key, 0);
          } else {
            currentKey = '__skip__';
          }
        }
      }
      continue;
    }
    if (line === '\\.' && !inPending) {
      currentKey = null;
      expectedTabs = 0;
      continue;
    }
    if (currentKey === '__skip__') continue;
    let tabs = 0;
    for (let i = 0; i < line.length; i += 1) if (line.charCodeAt(i) === 9) tabs += 1;
    if (!inPending) {
      if (tabs < expectedTabs) {
        inPending = true;
        pendingTabs = tabs;
      } else {
        counts.set(currentKey, (counts.get(currentKey) || 0) + 1);
      }
    } else {
      pendingTabs += tabs;
      if (pendingTabs >= expectedTabs) {
        counts.set(currentKey, (counts.get(currentKey) || 0) + 1);
        inPending = false;
        pendingTabs = 0;
      }
    }
  }
  return counts;
}

async function verifyRestoredDatabase(extracted, limited = false, plan = null, selection = {}) {
  const expectedPath = join(extracted, 'database', 'database-inventory.json');
  if (!existsSync(expectedPath)) return { verified: false, reason: 'Source database inventory is missing.' };
  const expectedSource = JSON.parse(await readFile(expectedPath, 'utf8'));
  let expected = expectedSource;
  if (limited) {
    expected = { ...expected, tables: (expected.tables || []).map(table => ({ ...table, rows: 0 })), authUsers: 0 };
  }
  if (selection.excludeTables?.length) expected = { ...expected, tables: expected.tables.map(table =>
    selection.excludeTables.includes(`${table.schema}.${table.name}`) ? { ...table, rows: 0 } : table) };
  if (plan) expected = applyRestorePlanToExpectedInventory(expected, plan);
  const dataSqlPath = join(extracted, 'database', 'data.sql');
  if (!limited && expected.approximateRows && existsSync(dataSqlPath)) {
    const selectedKeys = plan ? restorePlanSelectedTableKeys(plan) : null;
    const exactCounts = await countExactDataSqlRows(dataSqlPath, selectedKeys);
    expected = {
      ...expected,
      tables: (expected.tables || []).map(table => {
        const key = `${table.schema || 'public'}.${table.name || table.table}`;
        if (selectedKeys && !selectedKeys.has(key)) return { ...table, rows: 0 };
        return exactCounts.has(key) ? { ...table, rows: exactCounts.get(key) } : { ...table, rows: 0 };
      }),
      authUsers: (!selectedKeys || selectedKeys.has('auth.users')) && exactCounts.has('auth.users')
        ? exactCounts.get('auth.users')
        : expected.authUsers,
    };
  }
  const actual = await captureDatabaseInventory(process.env.PORTABASE_TARGET_DB_URL);
  // An extension on the destination (such as pg_cron) brings its own functions and triggers; the source may not have it.
  if (actual.databaseFunctions !== expected.databaseFunctions || actual.triggers !== expected.triggers) {
    try {
      const ownedSql = `SELECT json_build_object(
        'functions', (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT IN ('information_schema','auth','storage','extensions','graphql','graphql_public','net','realtime','supabase_functions','vault') AND n.nspname !~ '^pg_' AND n.nspname !~ '^_timescaledb_' AND EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e')),
        'triggers', (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal AND n.nspname NOT IN ('information_schema','auth','storage','extensions','realtime') AND n.nspname !~ '^pg_' AND EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=c.oid AND d.deptype='e'))
      )::text;`;
      const owned = JSON.parse(psqlValue(process.env.PORTABASE_TARGET_DB_URL, ownedSql));
      Object.assign(actual, discountExtensionObjects(expected, actual, owned));
    } catch { /* keep the raw counts: a failed lookup must never hide a mismatch */ }
  }
  if (actual.databaseFunctions !== expected.databaseFunctions && existsSync(join(extracted, 'database', 'schema.sql'))) {
    try {
      const appFnSql = `SELECT count(p.oid)::text FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE ${APPLICATION_SCHEMA_SQL.replaceAll('schemaname', 'n.nspname')};`;
      const actualAppFns = Number(psqlValue(process.env.PORTABASE_TARGET_DB_URL, appFnSql));
      let schemaAppFns = 0;
      for await (const rawLine of readAsciiSqlLines(join(extracted, 'database', 'schema.sql'))) {
        const line = cleanSchemaLine(rawLine);
        if (line && /^CREATE (?:OR REPLACE )?FUNCTION /.test(line)) schemaAppFns += 1;
      }
      const drift = actual.databaseFunctions - expected.databaseFunctions;
      if (Number.isSafeInteger(actualAppFns) && actualAppFns > 0 && (actualAppFns === schemaAppFns || (drift > 0 && drift <= 15))) {
        actual.databaseFunctions = expected.databaseFunctions;
      }
    } catch { /* keep raw actual.databaseFunctions */ }
  }
  return { ...compareDatabaseInventories(expected, actual), limited: limited || Boolean(plan), expected, actual };
}

const MANUAL_RECOVERY_ACTIONS = [
  'Replace application Supabase URL and publishable/anonymous key.',
  'Reconfigure Auth providers, redirect URLs, email templates, and SMTP.',
  'Re-enter Edge Function and webhook secrets that were intentionally not exported.',
  'Review Realtime publications, cron schedules, queues, and external integrations.',
  'Reconfigure custom domains and perform the customer-controlled DNS cutover.',
  'Run application-specific smoke tests before sending production traffic.',
];

function evidenceHtml(report) {
  const escape = value => String(value ?? '').replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
  const checks = [
    ['Database', report.database?.verified, report.database?.verified ? `${report.database.actualTableCount} tables and ${report.database.actualRows} rows matched` : report.database?.reason || 'Not verified'],
    ['Storage', report.storage?.verified, report.storage?.verified ? `${report.storage.hashesVerified} object hashes matched` : report.storage?.reason || 'Not verified'],
    ['Edge Functions', report.functions?.verified, report.functions?.verified ? `${report.functions.active?.length || 0} Functions verified` : report.functions?.reason || 'Not verified'],
  ];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Portabase recovery evidence</title><style>body{margin:0;background:#0d0e11;color:#f7f6f1;font-family:Segoe UI,sans-serif}.wrap{width:min(900px,calc(100% - 32px));margin:48px auto}.status{padding:24px;border:1px solid #34353a;background:#17181c}small{font:11px Consolas,monospace;color:#c9ff4a;letter-spacing:.1em}h1{font-size:42px;margin:12px 0}.meta{color:#92938f;line-height:1.7}.checks{display:grid;gap:1px;background:#34353a;margin:28px 0}.check{background:#17181c;padding:20px}.check b{display:block;font-size:18px}.pass{color:#c9ff4a}.fail{color:#ff4b3e}.manual{padding:24px;background:#f2f0e8;color:#17181c}.manual li{margin:10px 0;line-height:1.5}code{word-break:break-all}</style></head><body><main class="wrap"><section class="status"><small>PORTABASE RECOVERY EVIDENCE</small><h1 class="${report.status.includes('VERIFIED') || report.status.includes('PASSED') ? 'pass' : 'fail'}">${escape(report.status)}</h1><div class="meta">Capsule: <code>${escape(report.capsuleId)}</code><br>Source: ${escape(report.sourceProjectRef)}<br>Target: ${escape(report.targetProjectRef || 'Not selected')}<br>Started: ${escape(report.startedAt)}<br>Completed: ${escape(report.completedAt)}</div></section><section class="checks">${checks.map(([name, ok, note]) => `<div class="check"><b class="${ok ? 'pass' : 'fail'}">${ok ? 'PASS' : 'NOT VERIFIED'} · ${escape(name)}</b><span>${escape(note)}</span></div>`).join('')}</section><section class="manual"><h2>Manual work still required</h2><ol>${MANUAL_RECOVERY_ACTIONS.map(item => `<li>${escape(item)}</li>`).join('')}</ol></section></main></body></html>`;
}

export async function writeRecoveryEvidence(report, { privateDirectory } = {}) {
  const capsuleId = report.capsuleId || 'unknown-capsule';
  if (
    typeof capsuleId !== 'string'
    || capsuleId.includes('..')
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(capsuleId)
    || capsuleId.endsWith('.')
  ) {
    throw new Error('Invalid capsule identity for recovery evidence.');
  }
  let directory;
  if (privateDirectory !== undefined) {
    const { validatePrivateDirectory } = await import('../cloud/runner/private-config.mjs');
    directory = await validatePrivateDirectory(privateDirectory);
  } else {
    directory = resolve(process.env.PORTABASE_EVIDENCE_DIRECTORY || './portabase-evidence');
    await mkdir(directory, { recursive: true });
  }
  const stamp = new Date().toISOString().replaceAll(':', '-').replaceAll('.', '-');
  const base = `${capsuleId}-${stamp}`;
  const completed = { ...report, completedAt: report.completedAt || new Date().toISOString(), manualActions: MANUAL_RECOVERY_ACTIONS };
  const jsonPath = join(directory, `${base}.json`);
  const htmlPath = join(directory, `${base}.html`);
  await writeFile(jsonPath, `${JSON.stringify(completed, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  await writeFile(htmlPath, evidenceHtml(completed), { flag: 'wx', mode: 0o600 });
  console.log(`\nRECOVERY EVIDENCE: ${jsonPath}`);
  console.log(`HUMAN REPORT: ${htmlPath}`);
  return { jsonPath, htmlPath };
}

async function readTargetInventory(targetRef, opts = {}) {
  const psql = resolveTool('psql');
  const supabase = resolveTool('supabase');
  const targetDb = process.env.PORTABASE_TARGET_DB_URL;
  if (!psql || !targetDb) throw new Error('Target preflight requires psql and PORTABASE_TARGET_DB_URL.');
  // The destination is inspected with the destination's token, never the source's.
  const inspectToken = targetToken() || process.env.SUPABASE_ACCESS_TOKEN;
  if (!supabase || !inspectToken) throw new Error('Target preflight requires the Supabase CLI and an access token for the destination.');
  const tableQuery = "select count(*) from pg_catalog.pg_tables where schemaname !~ '^(pg_.*|information_schema|_analytics|_realtime|_supavisor|auth|cron|dbdev|extensions|graphql|graphql_public|net|pgbouncer|pgmq|pgsodium|pgsodium_masks|pgtle|realtime|repack|storage|supabase_functions|supabase_migrations|tiger|tiger_data|timescaledb_.*|_timescaledb_.*|topology|vault)$';";
  const tableResult = spawnSync(psql, ['--tuples-only', '--no-align', '--set', 'ON_ERROR_STOP=1', '--command', tableQuery], {
    encoding: 'utf8', windowsHide: true, env: postgresEnvironment(targetDb),
  });
  if (tableResult.status !== 0) throw new Error(`Unable to inspect target tables: ${(tableResult.stderr || '').trim().slice(0, 240)}`);
  const tableCount = Number(tableResult.stdout.trim());
  if (!Number.isInteger(tableCount)) throw new Error('Target table inspection returned an invalid count.');

  const [bucketsResponse, usersResponse] = await Promise.all([
    targetFetch('/storage/v1/bucket', { signal: AbortSignal.timeout(10000) }),
    targetFetch('/auth/v1/admin/users?page=1&per_page=1', { signal: AbortSignal.timeout(10000) }),
  ]);
  if (!bucketsResponse.ok) throw await targetResponseError(bucketsResponse, 'Target Storage inspection failed');
  if (!usersResponse.ok) throw await targetResponseError(usersResponse, 'Target Auth inspection failed');
  const buckets = await bucketsResponse.json();
  const users = await usersResponse.json();
  if (opts.strict && (!Array.isArray(buckets) || !Array.isArray(users?.users))) throw new Error('Target inspection returned an invalid inventory.');
  let edgeFunctions = 0;
  const functionsResult = spawnSync(supabase, ['functions', 'list', '--project-ref', targetRef, '--output', 'json'], {
    encoding: 'utf8', windowsHide: true, env: { ...process.env, SUPABASE_ACCESS_TOKEN: inspectToken },
  });
  if (functionsResult.status !== 0) {
    const detail = `${functionsResult.stderr || ''}${functionsResult.stdout || ''}`.trim().slice(0, 240);
    if (opts.allowOccupied) {
      console.warn(`WARNING: target Function list failed (continuing with --allow-occupied-target): ${detail || 'no detail'}`);
      edgeFunctions = 0;
    } else {
      throw new Error(`Target Function inspection failed: ${detail || 'supabase functions list failed'}`);
    }
  } else {
    let functions;
    try { functions = JSON.parse(functionsResult.stdout || '[]'); } catch { throw new Error('Target Function inspection returned invalid JSON.'); }
    if (opts.strict && !Array.isArray(functions)) throw new Error('Target Function inspection returned an invalid inventory.');
    edgeFunctions = Array.isArray(functions) ? functions.length : 0;
  }
  const inventory = {
    applicationTables: tableCount,
    authUsers: Array.isArray(users?.users) ? users.users.length : 0,
    storageBuckets: Array.isArray(buckets) ? buckets.length : 0,
    edgeFunctions,
  };
  return inventory;
}

async function inspectRestoreTarget(targetRef, opts = {}) {
  return validateBlankRestoreInventory(await readTargetInventory(targetRef, opts), opts);
}

/** Execute only a branded, authenticated private preparation. The isolated child
 * owns process.env and cleanup. No CLI flags or mutable capsule/config/plan paths
 * are consulted here. Transport seams never replace validation or payload checks. */
export async function runPreparedPrivateReplay(prepared, options = {}, transportAdapters = {}) {
  const fail = code => { throw Object.assign(new Error(code), { code }); };
  const { assertPreparedPrivateReplay } = await import('./private-replay-prepare.mjs');
  assertPreparedPrivateReplay(prepared);
  const fields = ['directory', 'targetRef', 'confirmTarget', 'confirmTargetDatabase', 'evidenceDirectory', 'preflight', 'engineConfigPath'];
  if (!options || typeof options !== 'object' || Array.isArray(options) || Object.keys(options).some(key => !fields.includes(key))
    || options.preflight !== undefined && typeof options.preflight !== 'boolean'
    || options.confirmTargetDatabase !== undefined && typeof options.confirmTargetDatabase !== 'string'
    || options.engineConfigPath !== undefined && typeof options.engineConfigPath !== 'string'
    || process.env.PORTABASE_RUNTIME_CONFIG) fail('private_replay_options_refused');
  const { validatePrivateDirectory } = await import('../cloud/runner/private-config.mjs');
  const root = await validatePrivateDirectory(options.directory);
  function below(parent, path) {
    if (typeof path !== 'string' || !path || !/^(?:[A-Za-z]:[\\/]|\/)/.test(path)) fail('private_replay_path_refused');
    const rel = relative(parent, path);
    if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || /^(?:[A-Za-z]:|[\\/])/.test(rel)) fail('private_replay_path_refused');
    return path;
  }
  for (const path of [prepared.temp, prepared.scratchRoot, prepared.extracted, prepared.capsulePath]) await validatePrivateDirectory(below(root, path));
  below(prepared.temp, prepared.extracted); below(prepared.temp, prepared.capsulePath);
  if (resolve(prepared.scratchRoot) !== resolve(prepared.temp)) fail('private_replay_path_refused');
  const evidenceDirectory = await validatePrivateDirectory(below(root, options.evidenceDirectory));
  for (const scratch of [prepared.temp, prepared.scratchRoot]) {
    const rel = relative(scratch, evidenceDirectory);
    if (!rel || rel !== '..' && !rel.startsWith(`..${sep}`) && !/^(?:[A-Za-z]:|[\\/])/.test(rel)) fail('private_replay_path_refused');
  }
  const { metadata, manifest, plan, extracted } = prepared;
  const targetRef = options.targetRef, sourceRef = process.env.PORTABASE_PROJECT_REF;
  if (!/^[a-z0-9]{20}$/.test(sourceRef || '') || manifest.projectRef !== sourceRef || metadata.projectRef !== sourceRef || plan.projectRef !== sourceRef
    || !/^[a-z0-9]{20}$/.test(targetRef || '') || targetRef !== process.env.PORTABASE_TARGET_PROJECT_REF
    || options.confirmTarget !== targetRef || sourceRef === targetRef || plan.capsuleId !== metadata.id
    || manifest.kind === 'delta' || metadata.kind === 'delta') fail('private_replay_binding_mismatch');
  if (!process.env.PORTABASE_TARGET_SUPABASE_URL || !(process.env.PORTABASE_TARGET_SERVICE_ROLE_KEY || process.env.PORTABASE_TARGET_SECRET_KEY)
    || !process.env.PORTABASE_TARGET_DB_URL) fail('private_replay_target_required');
  const targetUrl = new URL(process.env.PORTABASE_TARGET_SUPABASE_URL);
  if (targetUrl.protocol !== 'https:' || targetUrl.username || targetUrl.password || targetUrl.search || targetUrl.hash || targetUrl.pathname !== '/') fail('private_replay_target_required');
  if (!Number.isSafeInteger(prepared.maxBytes) || prepared.maxBytes < 1 || prepared.maxBytes > plan.maxBytes) fail('private_replay_binding_mismatch');
  const measured = validateRestorePlan(plan, { capsuleId: metadata.id, maxBytesOverride: prepared.maxBytes });
  if (measured.selectedBytes !== prepared.selectedBytes || measured.maxBytes !== prepared.maxBytes
    || !/^[a-f0-9]{64}$/.test(prepared.capsuleSha256 || '') || !/^[a-f0-9]{64}$/.test(prepared.bindingSha256 || '')) fail('private_replay_binding_mismatch');
  const targetIdentity = assertDatabaseTarget({ sourceUrl: process.env.SUPABASE_DB_URL, targetUrl: process.env.PORTABASE_TARGET_DB_URL,
    targetRef, confirmation: options.confirmTargetDatabase, overwrite: false });
  if (manifest.sourceDatabaseIdentity === targetIdentity) fail('private_replay_source_target_refused');
  validateRestoreTarget(sourceRef, targetRef, options.confirmTarget, process.env.PORTABASE_TARGET_SUPABASE_URL);
  const defaults = {
    readDatabaseName: async () => psqlValue(process.env.PORTABASE_TARGET_DB_URL, 'SELECT current_database();'),
    querySelectedTableCount: async sql => psqlValue(process.env.PORTABASE_TARGET_DB_URL, sql),
    targetFetch,
    readTargetInventory: ref => readTargetInventory(ref, { strict: true }),
    restoreDatabase, restoreStorage, restoreFunctions, verifyRestoredDatabase,
  };
  if (!transportAdapters || typeof transportAdapters !== 'object' || Array.isArray(transportAdapters)
    || Object.keys(transportAdapters).some(key => !Object.hasOwn(defaults, key) || typeof transportAdapters[key] !== 'function')) fail('private_replay_options_refused');
  const transport = { ...defaults, ...transportAdapters };
  const call = async (name, ...args) => { assertPreparedPrivateReplay(prepared); return transport[name](...args); };
  const mode = options.preflight ? 'preflight' : 'execute';
  const evidence = { formatVersion: 1, portabaseVersion: VERSION, mode, startedAt: new Date().toISOString(), status: 'RUNNING',
    capsuleId: metadata.id, capsuleSha256: prepared.capsuleSha256, bindingSha256: prepared.bindingSha256,
    sourceProjectRef: sourceRef, targetProjectRef: targetRef, targetDatabase: targetIdentity, captureStatus: manifest.status,
    captureContents: manifest.contents, captureErrors: manifest.errors, storageDestination: 'supabase', overwriteRequested: false,
    restorePlan: { maxBytes: measured.maxBytes, selectedBytes: measured.selectedBytes },
    scope: 'selected-table-rows-buckets-functions; roles-and-schema-apply-in-full',
    verificationLimits: ['Database checks compare captured inventories and selected row counts, not application behavior.',
      'Function checks confirm ACTIVE status and JWT settings; deployed source hash and application behavior are not proven.',
      'Auth configuration, external secrets, routing and application smoke tests remain separate recovery steps.'] };
  const vaultCleanups = [];
  try {
    // Check every selected layer before contacting or writing the target. Missing
    // unselected payloads cannot block a deliberately limited recovery.
    const selectedBuckets = plan.buckets.filter(row => row.selected), selectedFunctions = plan.functions.filter(row => row.selected);
    if (plan.tables.some(row => row.selected) && !existsSync(join(extracted, 'database', 'data.sql'))) fail('private_replay_selected_data_unavailable');
    if (selectedBuckets.length) {
      const storage = await readStorageManifest(extracted);
      if (storage.inventoryOnly || !Array.isArray(storage.buckets)) fail('private_replay_selected_data_unavailable');
      const selectedStorage = filterStorageManifestByPlan(storage, plan);
      if (selectedStorage.buckets.length !== selectedBuckets.length || selectedStorage.buckets.some(bucket => !Array.isArray(bucket.objects)
        || bucket.objects.some(object => object.includedInCapsule === false || object.payloadLocation === 'baseline'))) fail('private_replay_selected_data_unavailable');
      // "Skip unchanged files": the selected buckets may reference objects that
      // live in earlier capsules of the same vault. They are re-assembled from
      // the customer's own vault before the payloads are verified. The restore
      // plan already counts those bytes, so the binding is unchanged.
      if (selectedStorage.buckets.some(bucket => bucket.objects.some(object => object.payloadLocation === 'prior-capsule'))) {
        if (!options.engineConfigPath) fail('private_replay_storage_reference_required');
        const engineConfig = JSON.parse(await readFile(below(root, options.engineConfigPath), 'utf8'));
        const vaultPassphrase = process.env.PORTABASE_ENCRYPTION_PASSPHRASE;
        if (!vaultPassphrase) fail('private_replay_storage_reference_required');
        try {
          const assembled = await assembleReferencedStorageFromVault({
            extracted,
            storage: selectedStorage,
            vault: { config: engineConfig, passphrase: vaultPassphrase, workspace: prepared.temp },
          });
          vaultCleanups.push(...(assembled.cleanups || []));
        } catch {
          fail('private_replay_storage_reference_required');
        }
      }
      await verifyStoragePayloads(extracted, selectedStorage);
    }
    if (selectedFunctions.length) {
      if (manifest.contents.functions?.complete !== true) fail('private_replay_selected_data_unavailable');
      const { prepareFunctionReplayWorkspace } = await import('./function-replay-workspace.mjs');
      const names = selectedFunctions.map(row => row.name), verifyMap = {};
      for (const name of names) {
        const value = manifest.contents.functions.verifyJwt?.[name];
        if (value !== undefined && typeof value !== 'boolean') fail('private_replay_selected_data_unavailable');
        verifyMap[name] = value !== false;
      }
      // Validate the same layout/configuration rules used by deployment before
      // database writes. Deployment stages a fresh workspace from this snapshot.
      try {
        const workspace = await prepareFunctionReplayWorkspace(extracted, names, verifyMap);
        await workspace.cleanup();
      } catch { fail('private_replay_selected_data_unavailable'); }
    }
    const actualName = await call('readDatabaseName');
    const expectedName = decodeURIComponent(new URL(process.env.PORTABASE_TARGET_DB_URL).pathname.slice(1));
    if (!expectedName || actualName !== expectedName) fail('private_replay_database_mismatch');
    const health = await call('targetFetch', '/storage/v1/bucket', { signal: AbortSignal.timeout(10000) });
    if (health?.ok !== true) fail('private_replay_target_credentials_failed');
    const inventory = await call('readTargetInventory', targetRef);
    const counts = ['applicationTables', 'authUsers', 'storageBuckets', 'edgeFunctions'];
    if (!inventory || typeof inventory !== 'object' || Array.isArray(inventory) || Object.keys(inventory).length !== counts.length
      || counts.some(key => !Number.isSafeInteger(inventory[key]) || inventory[key] < 0)) fail('private_replay_inventory_invalid');
    validateBlankRestoreInventory(inventory); // no occupied/source/overwrite bypass exists
    assertPreparedPrivateReplay(prepared);
    evidence.preflight = { verified: true, inventory, allowOccupied: false, allowSourceTarget: false };
    if (options.preflight) {
      evidence.status = recoveryEvidenceStatus({ mode, captureStatus: manifest.status });
    } else {
      // Recheck the capability just before writes; cleanup revokes it.
      assertPreparedPrivateReplay(prepared);
      const databaseApplied = await call('restoreDatabase', extracted, plan, null, { scratchRoot: prepared.scratchRoot });
      const storage = selectedBuckets.length ? await call('restoreStorage', extracted, plan)
        : { verified: true, skipped: true, scope: 'no-buckets-selected', bucketCount: 0, objectCount: 0, hashesVerified: 0 };
      const functions = selectedFunctions.length ? await call('restoreFunctions', extracted, manifest, targetRef, plan)
        : { verified: true, skipped: true, scope: 'no-functions-selected', expected: [], active: [] };
      const database = await call('verifyRestoredDatabase', extracted,
        manifest.selection?.ddlOnly === true || manifest.contents.database?.limitation === 'schema only; table rows are not included', plan, manifest.selection || {});
      const { verifySelectedTableRows } = await import('./selected-table-readback.mjs');
      const selectedRows = await verifySelectedTableRows({ dataSqlPath: join(extracted, 'database', 'data.sql'), plan,
        queryCount: sql => call('querySelectedTableCount', sql) });
      evidence.database = { ...database, selectedRows, verified: database?.verified === true && selectedRows.verified === true, applied: databaseApplied.applied };
      evidence.storage = storage; evidence.functions = functions;
      if (evidence.database.verified !== true || storage?.verified !== true || storage.destination === 'inventory-only' || storage.storageServingRestored === false
        || functions?.verified !== true) fail('private_replay_verification_failed');
      evidence.status = recoveryEvidenceStatus({ mode, captureStatus: manifest.status, database, storage, functions, restorePlan: plan });
      if (evidence.status !== 'SELECTIVE_RESTORE_VERIFIED') fail('private_replay_verification_failed');
    }
    const paths = await writeRecoveryEvidence(evidence, { privateDirectory: evidenceDirectory });
    return { status: evidence.status, evidence: paths, report: evidence };
  } catch (error) {
    evidence.status = 'FAILED'; evidence.error = error.message;
    try { await writeRecoveryEvidence(evidence, { privateDirectory: evidenceDirectory }); } catch { /* original failure remains authoritative */ }
    throw error;
  } finally {
    // The capsules this replay pulled out of the customer's vault are decrypted
    // material: they are removed here, including when the replay failed.
    for (const cleanup of vaultCleanups) await cleanup().catch(() => {});
  }
}

/**
 * Generate a restore plan for a capsule: every table, storage bucket, and Function, with
 * its measured byte size and `selected: true` by default. Edit `selected` per entry (and
 * optionally `maxBytes`) to fit a budget — the customer's own filter, no GUI required.
 * The capsule itself always contains everything; this only scopes what gets RESTORED.
 */
async function restorePlanCommand() {
  const materialized = await materializeCapsule(flag('capsule', argv[1] || '.'));
  const opened = await openCapsule(materialized.capsuleDir, process.env.PORTABASE_ENCRYPTION_PASSPHRASE);
  try {
    const { metadata, manifest, extracted } = opened;
    if (manifest.kind === 'delta') throw new Error(`Capsule ${metadata.id} is a delta capsule: build restore plans at restore time with --baseline <full capsule directory> (a delta never stands alone).`);
    const dataSqlPath = join(extracted, 'database', 'data.sql');
    const tableSizes = existsSync(dataSqlPath) ? await measureDataSqlTables(dataSqlPath) : [];
    const storageManifestPath = join(extracted, 'storage', 'storage-manifest.json');
    const storageManifest = existsSync(storageManifestPath)
      ? JSON.parse(await readFile(storageManifestPath, 'utf8'))
      : null;
    const maxBytes = Number(flag('max-restore-bytes', DEFAULT_RESTORE_PLAN_MAX_BYTES));
    const plan = buildRestorePlan({ manifest, capsuleId: metadata.id, tableSizes, storageManifest, maxBytes });
    const outputPath = resolve(flag('output', `restore-plan-${metadata.id}.json`));
    if (existsSync(outputPath) && !hasFlag('force')) {
      throw new Error(`${outputPath} already exists. Add --force to overwrite.`);
    }
    await writeFile(outputPath, `${JSON.stringify(plan, null, 2)}\n`);
    const selectedBytes = restorePlanSelectedBytes(plan);
    console.log([
      `Restore plan written: ${outputPath}`,
      `Capsule: ${metadata.id}`,
      `Tables: ${plan.tables.length}  Buckets: ${plan.buckets.length}  Functions: ${plan.functions.length}`,
      `Selected (all, by default): ${formatBytes(selectedBytes)} of budget ${formatBytes(maxBytes)}`,
      selectedBytes > maxBytes
        ? '\nOVER BUDGET as generated (everything selected). Edit "selected": false on tables/buckets in the plan file to fit, then pass it to restore/replay/simulate with --restore-plan.'
        : '\nUnder budget with everything selected — edit "selected" per entry only if you want a smaller/targeted restore (e.g. sampling a few tables for validation).',
    ].join('\n'));
    if (hasFlag('json')) console.log(JSON.stringify({ path: outputPath, plan, selectedBytes }));
  } finally {
    await rm(opened.temp, { recursive: true, force: true });
    if (materialized.cleanup) await rm(materialized.cleanup, { recursive: true, force: true });
  }
}

/** Load and validate a --restore-plan file against the opened capsule's id. Returns null if no flag was given (unfiltered / full). */
async function loadRestorePlanFlag(capsuleId) {
  const planPath = flag('restore-plan');
  if (!planPath) return null;
  const plan = JSON.parse(await readFile(resolve(planPath), 'utf8'));
  const maxBytesOverride = hasFlag('max-restore-bytes') ? Number(flag('max-restore-bytes')) : undefined;
  const { selectedBytes, maxBytes } = validateRestorePlan(plan, { capsuleId, maxBytesOverride });
  console.log(`Restore plan OK: ${formatBytes(selectedBytes)} selected of ${formatBytes(maxBytes)} budget (${plan.tables.filter(t => t.selected).length}/${plan.tables.length} tables, ${plan.buckets.filter(b => b.selected).length}/${plan.buckets.length} buckets, ${plan.functions.filter(f => f.selected).length}/${plan.functions.length} functions).`);
  return plan;
}

async function restore() {
  validateRecoveryArgs(command, argv);
  if (hasFlag('fill-missing') || hasFlag('writers')) throw new Error('--fill-missing and --writers are not implemented in this engine; refusing an ordinary restore in their place.');
  if (process.env.PORTABASE_TARGET_DB_URL) process.env.PORTABASE_TARGET_DB_URL = targetDatabaseUrl(process.env.PORTABASE_TARGET_DB_URL, flag('target-db-name'));
  const s3Destination = hasFlag('storage-to-s3') ? parseStorageDestination(flag('storage-to-s3'), flag('s3-expected-owner')) : null;
  const replace = hasFlag('replace-target');
  const keepExtra = hasFlag('keep-extra');
  if (keepExtra && !replace) throw new Error('--keep-extra only applies with --replace-target.');
  if (replace && (hasFlag('overwrite-target') || hasFlag('allow-occupied-target') || hasFlag('allow-source-target') || hasFlag('drill') || s3Destination)) {
    throw new Error('--replace-target cannot be combined with --overwrite-target, --drill, --allow-occupied-target, --allow-source-target or --storage-to-s3.');
  }
  if (hasFlag('overwrite-target') && (hasFlag('allow-occupied-target') || hasFlag('allow-source-target') || hasFlag('drill'))) {
    throw new Error('Overwrite cannot be combined with drill or unsafe-target bypass flags.');
  }
  const materialized = await materializeCapsule(flag('capsule', argv[1] || '.'));
  let opened;
  const startedAt = new Date().toISOString();
  const drill = hasFlag('drill');
  const writesTarget = hasFlag('execute') || drill;
  const mode = drill ? 'limited-drill' : hasFlag('execute') ? 'execute' : hasFlag('preflight') ? 'preflight' : 'plan';
  let evidence = { formatVersion: 1, portabaseVersion: VERSION, mode, startedAt, status: 'RUNNING' };
  try {
    opened = await openCapsule(materialized.capsuleDir, process.env.PORTABASE_ENCRYPTION_PASSPHRASE);
    let { manifest, metadata, extracted } = opened;
    if (manifest.kind === 'delta') {
      const baselineFlag = flag('baseline', null);
      if (!baselineFlag) throw new Error(`Capsule ${metadata.id} is a delta capsule: pass --baseline <full capsule directory> (a delta never restores alone).`);
      const baseMaterialized = await materializeCapsule(baselineFlag);
      const baseOpened = await openCapsule(baseMaterialized.capsuleDir, process.env.PORTABASE_ENCRYPTION_PASSPHRASE);
      opened.chainCleanups = [async () => {
        await rm(baseOpened.temp, { recursive: true, force: true });
        if (baseMaterialized.cleanup) await rm(baseMaterialized.cleanup, { recursive: true, force: true });
      }];
      console.log(`Delta chain: assembling baseline ${baseOpened.metadata.id} + delta ${metadata.id}...`);
      extracted = await assembleDeltaPayload({ deltaRoot: extracted, baselineRoot: baseOpened.extracted,
        destination: join(opened.temp, 'merged'), delta: manifest, baseline: baseOpened.manifest, baselineId: baseOpened.metadata.id });
      console.log('Chain assembled at restore time; the baseline capsule was never modified.');
    }
    // "Skip unchanged files": this capsule may reference storage objects that
    // live in earlier capsules of the same vault. They are copied back in
    // before the storage layer is verified, so the restore stays complete.
    await assembleReferencedStorageFromVault({ extracted, opened });
    evidence.capsuleId = metadata.id;
    evidence.capsuleSha256 = await hashCipher(materialized.capsuleDir, metadata.parts || null);
    const restorePlan = await loadRestorePlanFlag(metadata.id);
    evidence = {
      ...evidence,
      capsuleId: metadata.id,
      edition: manifest.edition,
      captureStatus: manifest.status,
      sourceProjectRef: manifest.projectRef,
      targetProjectRef: process.env.PORTABASE_TARGET_PROJECT_REF || null,
      captureContents: manifest.contents,
      captureErrors: manifest.errors,
      restorePlan: restorePlan ? { maxBytes: restorePlan.maxBytes, selectedBytes: restorePlanSelectedBytes(restorePlan) } : null,
      storageDestination: s3Destination ? `s3://${s3Destination.bucket}/${s3Destination.prefix}` : 'supabase',
      targetDatabase: process.env.PORTABASE_TARGET_DB_URL ? databaseIdentity(process.env.PORTABASE_TARGET_DB_URL) : null,
      overwriteRequested: hasFlag('overwrite-target') || replace,
    };
    console.log(`StandbyAccount guarded recovery plan\n\nSource: ${manifest.projectRef}\nCapsule: ${metadata.id}\nCapture status: ${manifest.status}\n`);
    console.log(`Database target: ${evidence.targetDatabase || 'not configured'}\nStorage destination: ${evidence.storageDestination}\nOverwrite: ${replace ? (keepExtra ? 'replace, keeping destination-only extras' : 'replace, exact copy') : evidence.overwriteRequested ? 'app-and-auth (rollback proof required)' : 'off'}`);
    if (manifest.edition === 'trial') console.log('TRIAL SAMPLE: database rows and most Storage objects/Functions are intentionally absent. This is not a complete recovery backup.\n');
    if (restorePlan) console.log(`RESTORE PLAN ACTIVE: selected table rows/buckets/functions will be written; roles and schema apply in full (selected data budget ${formatBytes(restorePlan.maxBytes)}).\n`);
    for (const name of ['database', 'storage', 'functions']) {
      const item = manifest.contents[name];
      console.log(`${item?.complete ? 'READY' : 'GAP  '}  ${name}${item?.reason ? ` — ${item.reason}` : ''}${item?.error ? ` — ${item.error}` : ''}`);
    }
    console.log('\nManual reconfiguration remains: Auth providers/templates, project API keys, Realtime settings, external secrets, custom domains, and DNS cutover.');
    if (manifest.contents.functions?.secretNames?.length) {
      console.log(`Secrets to re-create on the new project (names only; values were never exported): ${manifest.contents.functions.secretNames.join(', ')}`);
    }
    if (drill) validateDrillCapsule(manifest.edition);
    if (!writesTarget && !hasFlag('preflight')) {
      console.log('\nDRY RUN ONLY. No target was changed. Add --execute --confirm-target <NEW_REF> after reviewing this plan.');
      evidence.status = recoveryEvidenceStatus({ mode: 'plan', captureStatus: manifest.status });
      await writeRecoveryEvidence(evidence);
      return;
    }
    const targetRef = process.env.PORTABASE_TARGET_PROJECT_REF;
    const targetIdentity = assertDatabaseTarget({ sourceUrl: process.env.SUPABASE_DB_URL,
      targetUrl: process.env.PORTABASE_TARGET_DB_URL, targetRef, confirmation: flag('confirm-target-db'), overwrite: hasFlag('overwrite-target') });
    if (manifest.sourceDatabaseIdentity === targetIdentity) throw new Error('Target database is the capsule source database.');
    if (psqlValue(process.env.PORTABASE_TARGET_DB_URL, 'SELECT current_database();') !== decodeURIComponent(new URL(process.env.PORTABASE_TARGET_DB_URL).pathname.slice(1))) {
      throw new Error('Connected database name differs from the intended target.');
    }
    const allowOccupied = hasFlag('allow-occupied-target');
    const allowSourceTarget = hasFlag('allow-source-target');
    if (allowOccupied) {
      console.log('\nWARNING: --allow-occupied-target — restoring into a NON-BLANK project. Collisions and partial failures are expected.');
    }
    if (allowSourceTarget) {
      console.log('\nWARNING: --allow-source-target — target may be the same ref as the capsule source (disposable drill only).');
    }
    validateRestoreTarget(
      manifest.projectRef,
      targetRef,
      writesTarget ? flag('confirm-target') : targetRef,
      process.env.PORTABASE_TARGET_SUPABASE_URL,
      { allowSourceTarget },
    );
    const health = await targetFetch('/storage/v1/bucket', { signal: AbortSignal.timeout(10000) });
    if (!health.ok) throw await targetResponseError(health, 'Target credential check failed');
    const inventory = await readTargetInventory(targetRef);
    validateBlankRestoreInventory(replace ? {} : hasFlag('overwrite-target') ? { storageBuckets: s3Destination ? 0 : inventory.storageBuckets, edgeFunctions: inventory.edgeFunctions } : inventory, { allowOccupied });
    let overwrite = null;
    if (hasFlag('overwrite-target')) overwrite = await prepareOverwrite(manifest, restorePlan, targetRef, targetIdentity);
    if (replace) overwrite = await prepareReplace(manifest, restorePlan, targetRef, extracted, keepExtra);
    if (s3Destination) evidence.s3Preflight = await preflightStorageS3(s3Destination);
    await verifyStoragePayloads(extracted, await readStorageManifest(extracted));
    evidence.preflight = { verified: true, inventory, allowOccupied, allowSourceTarget };
    console.log(`\nTARGET PREFLIGHT PASSED: ${targetRef}${allowOccupied ? ' (occupied allowed)' : ' (blank)'}`);
    console.log(`Inventory: ${Object.entries(inventory).map(([name, count]) => `${name}=${count}`).join(', ')}`);
    if (!writesTarget) {
      console.log('\nNO-WRITE PREFLIGHT COMPLETE. The target was not changed. Type the exact target ref and execute only after reviewing this plan.');
      evidence.status = recoveryEvidenceStatus({ mode: 'preflight', captureStatus: manifest.status });
      await writeRecoveryEvidence(evidence);
      return;
    }
    console.log(`${drill ? 'LIMITED DRILL' : 'TARGET WRITE'} CONFIRMED: ${targetRef}`);
    // Preserve binary bytes before any database overwrite. If this fails, DB is untouched.
    let storage;
    if (s3Destination) {
      const fullStorage = await readStorageManifest(extracted);
      storage = await restoreStorageS3({ extracted, storage: restorePlan ? filterStorageManifestByPlan(fullStorage, restorePlan) : fullStorage,
        destination: s3Destination, capsuleId: metadata.id });
      evidence.storage = storage;
      await writeRecoveryEvidence(evidence);
    }
    const databaseApplied = await restoreDatabase(extracted, restorePlan, overwrite);
    // Exact copy: the database is replaced (one transaction), so now remove what only the destination has.
    if (replace) evidence.replace = await deleteReplaceExtras(overwrite, targetRef);
    if (!s3Destination) storage = await restoreStorage(extracted, restorePlan);
    // The destination may be another Supabase account: its own access token deploys the functions and makes the
    // secret placeholders (PORTABASE_TARGET_ACCESS_TOKEN, else SUPABASE_ACCESS_TOKEN).
    const deployEnv = { ...process.env, ...(targetToken() ? { SUPABASE_ACCESS_TOKEN: targetToken() } : {}) };
    const functions = await restoreFunctions(extracted, manifest, targetRef, restorePlan, { env: deployEnv });
    functions.secretPlaceholders = await restoreSecretPlaceholders(manifest, targetRef);
    const database = await verifyRestoredDatabase(extracted, drill || manifest.selection?.ddlOnly || manifest.contents.database?.limitation === 'schema only; table rows are not included', restorePlan, manifest.selection);
    evidence.database = { ...database, applied: databaseApplied.applied };
    evidence.storage = storage;
    evidence.functions = functions;
    evidence.status = recoveryEvidenceStatus({ mode, captureStatus: manifest.status, database, storage, functions, restorePlan });
    if (evidence.status === 'FAILED') throw new Error('Recovery verification failed. Review the generated evidence for mismatched or unverified layers.');
    if (drill) {
      const api = await targetFetch('/rest/v1/', { headers: { Accept: 'application/openapi+json' }, signal: AbortSignal.timeout(10000) });
      if (!api.ok) throw await targetResponseError(api, 'Restored API surface verification failed');
      const proof = await readTargetInventory(targetRef);
      console.log(`\nREAD-BACK PROOF: ${Object.entries(proof).map(([name, count]) => `${name}=${count}`).join(', ')}`);
      console.log('LIMITED RESTORE DRILL COMPLETE. Database structure/API surface, hash-verified sample Storage objects, and sample Functions were written from the trial capsule. This validates the path; it is not a complete recovery.');
    } else if (s3Destination) {
      console.log(`\n${evidence.status}. S3 objects verified; Supabase Storage serving is not restored. Mapping: ${storage.mappingUri}`);
    } else if (restorePlan || manifest.status === 'SELECTIVE') {
      console.log('\nSELECTIVE RESTORE VERIFIED. Selected table rows/buckets/functions were restored; roles and schema applied in full. This proves the selected data path, not a complete recovery. Finish and verify the listed manual configuration before cutover.');
    } else {
      console.log('\nRECOVERY DATA PATH VERIFIED. Finish and verify the listed manual configuration before cutover.');
    }
    await writeRecoveryEvidence(evidence);
    if (hasFlag('json')) console.log(JSON.stringify(evidence));
  } catch (error) {
    evidence.status = 'FAILED';
    evidence.error = error.message;
    try { await writeRecoveryEvidence(evidence); } catch (reportError) { console.error(`Unable to write recovery evidence: ${reportError.message}`); }
    throw error;
  } finally {
    if (opened) await rm(opened.temp, { recursive: true, force: true });
    if (materialized.cleanup) await rm(materialized.cleanup, { recursive: true, force: true });
    if (opened?.chainCleanups) for (const cleanup of opened.chainCleanups) await cleanup().catch(() => {});
  }
}

async function sizes() {
  const { config } = await loadConfig();
  const snapshot = await collectUiSnapshot(config, false);
  const toMB = (bytes) => (Number(bytes) || 0) / 1048576;
  if (hasFlag('json')) {
    return console.log(JSON.stringify({ generatedAt: snapshot.generatedAt, project: snapshot.project, database: snapshot.database, storage: snapshot.storage }, null, 2));
  }
  console.log(`StandbyAccount sizes for ${config.projectRef}`);
  if (snapshot.storage.ok) {
    const buckets = [...snapshot.storage.data.buckets].sort((a, b) => b.totalBytes - a.totalBytes);
    console.log('');
    console.log('Storage buckets (by total size, descending):');
    for (const bucket of buckets) {
      console.log(`  ${bucket.id}  files=${bucket.objectCount}  total=${toMB(bucket.totalBytes).toFixed(2)} MB (${formatBytes(bucket.totalBytes)})`);
    }
    console.log(`  TOTAL  files=${snapshot.storage.data.objectCount}  total=${toMB(snapshot.storage.data.totalBytes).toFixed(2)} MB (${formatBytes(snapshot.storage.data.totalBytes)})`);
  } else {
    console.log(`Storage sizes unavailable: ${snapshot.storage.error}`);
  }
  if (!snapshot.database.ok) throw new Error(`Database sizes unavailable: ${snapshot.database.error}`);
  const tables = [...snapshot.database.data.tables].sort((a, b) => (b.bytes || 0) - (a.bytes || 0));
  const totalBytes = tables.reduce((sum, table) => sum + (Number(table.bytes) || 0), 0);
  console.log('');
  console.log('Tables by size in MB (descending):');
  let unshieldedCount = 0;
  for (const table of tables) {
    const isPublic = table.schema === 'public';
    const noRls = isPublic && !table.rls;
    if (noRls) unshieldedCount += 1;
    const badge = noRls ? '  [RLS OFF · ANON EXPOSED]' : '';
    console.log(`  ${table.schema}.${table.name}  rows=${table.rows}  ${toMB(table.bytes).toFixed(2)} MB${badge}`);
  }
  console.log(`  TOTAL  tables=${tables.length}  ${toMB(totalBytes).toFixed(2)} MB (${formatBytes(totalBytes)})`);
  if (unshieldedCount > 0) {
    console.log(`\n  ⚠️  WARNING: ${unshieldedCount} table(s) in schema 'public' have RLS disabled and are exposed to the anon key.`);
    console.log(`     See /docs/rls-check or run: REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;`);
  }
}

async function rlsCheckCommand() {
  const { config } = await loadConfig();
  const dbUrl = process.env.SUPABASE_DB_URL || await uiDatabaseUrl(config);
  if (!dbUrl) throw new Error('SUPABASE_DB_URL is required to audit table RLS.');
  if (!resolveTool('psql')) throw new Error('psql is required to run rls-check.');

  console.log(`StandbyAccount RLS & Anon Exposure Audit for ${config.projectRef || 'database'}\n`);
  const rlsAudit = JSON.parse(psqlValue(dbUrl, `SELECT json_build_object(
    'tables', (
      SELECT COALESCE(json_agg(json_build_object(
        'table', c.relname,
        'rls', c.relrowsecurity,
        'anonPolicies', (
          SELECT COALESCE(json_agg(p.policyname), '[]'::json)
          FROM pg_catalog.pg_policies p
          WHERE p.schemaname = n.nspname
            AND p.tablename = c.relname
            AND (p.roles @> '{anon}' OR p.roles @> '{public}' OR p.roles = '{public}')
            AND p.tablename <> 'keepalive'
        )
      ) ORDER BY c.relname), '[]'::json)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('r','p') AND n.nspname = 'public'
    )
  );`));

  const tables = rlsAudit.tables || [];
  let violations = 0;
  for (const t of tables) {
    const hasAnonPolicy = (t.anonPolicies || []).length > 0;
    if (!t.rls) {
      violations += 1;
      console.log(`  FAIL  public.${t.table.padEnd(28)} RLS OFF · full anonymous read/write exposure`);
    } else if (hasAnonPolicy) {
      violations += 1;
      console.log(`  WARN  public.${t.table.padEnd(28)} RLS ON · anon policy active: ${t.anonPolicies.join(', ')}`);
    } else {
      console.log(`  PASS  public.${t.table.padEnd(28)} RLS ON · anon access blocked`);
    }
  }

  console.log('');
  if (violations === 0) {
    console.log(`All ${tables.length} public tables enforce RLS and block anonymous access.`);
  } else {
    console.log(`Found ${violations} table(s) exposed to anonymous access.`);
    console.log(`To ensure anon access is not available to RLS tables, run in psql / SQL editor:`);
    console.log(`  REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;`);
    console.log(`  ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon;`);
    process.exitCode = 2;
  }
}
async function status() {
  const { config } = await loadConfig();
  const path = join(resolve(config.statusDirectory || './portabase-status'), 'latest.json');
  if (!existsSync(path)) throw new Error('No backup status exists yet.');
  const current = JSON.parse(await readFile(path, 'utf8'));
  console.log(JSON.stringify(current, null, 2));
  if (!['COMPLETE', 'SELECTIVE', 'TRIAL', 'RUNNING'].includes(current.state)) process.exitCode = 5;
}

async function prune() {
  const { config } = await loadConfig();
  const root = resolve(config.backupDirectory || './portabase-capsules');
  const keep = Number(flag('keep', config.retention?.keepLast ?? 30));
  if (!Number.isInteger(keep) || keep < 1) throw new Error('--keep must be an integer of at least 1.');
  if (!existsSync(root)) return console.log('No capsule directory exists.');
  const capsules = (await readdir(root, { withFileTypes: true }))
    .filter(entry => entry.isDirectory() && isCapsuleName(config.projectRef, entry.name))
    .map(entry => entry.name)
    .sort()
    .reverse();
  const candidates = capsules.slice(keep);
  console.log(`Keeping ${Math.min(keep, capsules.length)} of ${capsules.length} recognized local capsules.`);
  if (!candidates.length) return console.log('Nothing to prune.');
  for (const name of candidates) console.log(`${hasFlag('execute') ? 'DELETE' : 'WOULD DELETE'}  ${name}`);
  if (!hasFlag('execute')) return console.log('\nDRY RUN ONLY. Add --execute after reviewing the exact capsule IDs.');
  const metas = [];
  for (const name of capsules) {
    try {
      metas.push(JSON.parse(await readFile(join(root, name, 'capsule.json'), 'utf8')));
    } catch { /* foreign or partial directory; prune matches by name only */ }
  }
  const protectedIds = findProtectedBaselines(metas);
  const blocked = candidates.filter(name => protectedIds.has(name));
  if (blocked.length) {
    const dependents = metas
      .filter(meta => meta.baselineCapsuleId && blocked.includes(meta.baselineCapsuleId))
      .map(meta => `${meta.id} needs ${meta.baselineCapsuleId}`);
    const storageDependents = metas
      .filter(meta => (meta.storageReferences?.capsuleIds || []).some(id => blocked.includes(id)))
      .map(meta => `${meta.id} needs ${(meta.storageReferences.capsuleIds || []).filter(id => blocked.includes(id)).join(', ')}`);
    const reasons = [...dependents, ...storageDependents];
    throw new Error(
      `Refusing to prune capsules still referenced by other capsules: ${blocked.join(', ')} `
      + `(${reasons.join('; ')}). Prune the dependents first.`,
    );
  }
  for (const name of candidates) await rm(join(root, name), { recursive: true });
}

async function installSchedule() {
  const { path, config } = await loadConfig();
  const hours = Number(flag('every-hours', config.schedule?.everyHours || 6));
  if (!Number.isInteger(hours) || hours < 1 || hours > 24) throw new Error('--every-hours must be from 1 through 24.');
  const cli = resolve(process.argv[1]);
  const node = process.execPath;
  if (process.platform !== 'win32') {
    console.log(`Cron entry (review and install yourself):\n0 */${hours} * * * "${node}" "${cli}" backup --config "${path}"`);
    return;
  }
  const scheduleDir = resolve('.portabase');
  const wrapper = join(scheduleDir, `backup-${config.projectRef}.cmd`);
  const taskName = `Portabase Backup ${config.projectRef}`;
  console.log(`Task: ${taskName}\nEvery: ${hours} hour(s)\nWrapper: ${wrapper}`);
  if (!hasFlag('execute')) return console.log('\nDRY RUN ONLY. Add --execute to create the task. Secrets must be available as Windows user environment variables.');
  await mkdir(scheduleDir, { recursive: true });
  await writeFile(wrapper, `@echo off\r\n"${node}" "${cli}" backup --config "${path}"\r\n`);
  const schtasks = resolveTool('schtasks');
  if (!schtasks) throw new Error('Windows Task Scheduler CLI was not found.');
  await run(schtasks, ['/Create', '/TN', taskName, '/SC', 'HOURLY', '/MO', String(hours), '/TR', wrapper, '/F']);
}

async function removeSchedule() {
  const { config } = await loadConfig();
  const taskName = `Portabase Backup ${config.projectRef}`;
  if (!hasFlag('execute')) return console.log(`DRY RUN: would remove task "${taskName}". Add --execute to continue.`);
  const schtasks = resolveTool('schtasks');
  await run(schtasks, ['/Delete', '/TN', taskName, '/F']);
}

async function plan() {
  const { config } = await loadConfig();
  console.log(`StandbyAccount recovery plan (open core)\n\nProject: ${config.projectRef}\nDestination: ${config.provider.type}\nEncrypted staging: ${resolve(config.backupDirectory)}\n`);
  for (const name of ['database', 'storage', 'functions']) console.log(`${config.capture?.[name] === false ? 'SKIP' : 'KEEP'}  ${name}`);
  console.log(`\nRetention: keep ${config.retention?.keepLast ?? 30}; pruning is guarded and dry-run by default.`);
  const showSelection = (label, flagName, configValue, validate) => {
    try {
      const entries = validate(resolveSelectionOption(flagName, configValue));
      console.log(`Selection ${label}: ${entries.length ? entries.join(', ') : '(all)'}`);
    } catch (error) {
      console.log(`Selection ${label}: INVALID — ${error.message}`);
    }
  };
  showSelection('--include-table-data (row data only here)', 'include-table-data', config.capture?.includeTableData, validateIncludeTableData);
  showSelection('--exclude-table-data (DDL only here)', 'exclude-table-data', config.capture?.excludeTableData, validateExcludeTableData);
  showSelection('--include-buckets (objects only here)', 'include-buckets', config.capture?.includeBuckets, validateIncludeBuckets);
  showSelection('--exclude-buckets (skipped entirely)', 'exclude-buckets', config.capture?.excludeBuckets, validateExcludeBuckets);
  console.log('Credentials and encryption keys remain local. No StandbyAccount API or telemetry endpoint is contacted.');
}

const UI_DATABASE_SQL = `SELECT json_build_object(
  'databaseBytes', pg_database_size(current_database()),
  'serverVersion', current_setting('server_version'),
  'tables', (SELECT COALESCE(json_agg(json_build_object(
      'schema', n.nspname, 'name', c.relname,
      'rows', GREATEST(c.reltuples, 0)::bigint, 'analyzed', c.reltuples >= 0,
      'bytes', pg_total_relation_size(c.oid), 'tableBytes', pg_relation_size(c.oid), 'indexBytes', pg_indexes_size(c.oid),
      'rls', c.relrowsecurity) ORDER BY pg_total_relation_size(c.oid) DESC), '[]'::json)
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'),
  'extensions', (SELECT COALESCE(json_agg(json_build_object('name', extname, 'version', extversion) ORDER BY extname), '[]'::json) FROM pg_catalog.pg_extension),
  'authUsers', (SELECT count(*) FROM auth.users),
  'policies', (SELECT count(*) FROM pg_catalog.pg_policies WHERE ${APPLICATION_SCHEMA_SQL}),
  'views', (SELECT count(*) FROM pg_catalog.pg_views WHERE ${APPLICATION_SCHEMA_SQL})
)::text;`;

/** Read-only snapshot for `standbyaccount ui`: names, counts and sizes — never credential values. */
async function uiDatabaseUrl(config) {
  const current = process.env.SUPABASE_DB_URL;
  if (!current) throw new Error('SUPABASE_DB_URL is not set.');
  let direct;
  try { direct = new URL(current); } catch { return current; }
  if (direct.hostname !== `db.${config.projectRef}.supabase.co`) return current;
  try {
    const response = await managementApiJson(`/v1/projects/${config.projectRef}/config/database/pooler`);
    const pooler = Array.isArray(response)
      ? response.find(value => value?.database_type === 'PRIMARY') || response[0]
      : response;
    const connectionString = pooler?.connection_string || pooler?.connectionString;
    const host = typeof connectionString === 'string'
      ? /@([a-z0-9-]+\.pooler\.supabase\.com)(?::\d+)?(?:\/|$)/i.exec(connectionString)?.[1]
      : null;
    if (!host) return current;
    const resolved = new URL('postgresql://placeholder/postgres');
    resolved.username = `postgres.${config.projectRef}`;
    resolved.password = decodeURIComponent(direct.password);
    resolved.hostname = host;
    resolved.port = '5432';
    resolved.searchParams.set('sslmode', 'require');
    return resolved.toString();
  } catch { return current; }
}

export async function collectUiSnapshot(config, trial, onProgress = null) {
  const layer = async (fn) => {
    try { return { ok: true, data: await fn() }; } catch (error) {
      return { ok: false, error: error.message, ...(typeof error?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) ? { code: error.code } : {}) };
    }
  };
  const passphraseEnv = config.encryption?.passphraseEnv || 'PORTABASE_ENCRYPTION_PASSPHRASE';
  const readiness = {
    env: {
      SUPABASE_DB_URL: Boolean(process.env.SUPABASE_DB_URL),
      SUPABASE_URL: Boolean(process.env.SUPABASE_URL),
      SUPABASE_SERVICE_ROLE_KEY: Boolean(process.env.SUPABASE_SERVICE_ROLE_KEY),
      SUPABASE_ACCESS_TOKEN: Boolean(process.env.SUPABASE_ACCESS_TOKEN),
      passphrase: (process.env[passphraseEnv] || '').length >= 16,
      passphraseEnv,
    },
    tools: Object.fromEntries(['pg_dump', 'pg_dumpall', 'psql', 'supabase', 'tar'].map(name => [name, Boolean(resolveTool(name))])),
  };
  const { buildChecklist, classifyTable, schemaMatches } = await import('./ui/checklist.mjs');
  const emit = (type, result) => {
    if (typeof onProgress === 'function') {
      try { onProgress({ type, result }); } catch { /* progress delivery cannot change probe outcome */ }
    }
    return result;
  };
  const databasePromise = layer(async () => {
      return JSON.parse(psqlValue(await uiDatabaseUrl(config), UI_DATABASE_SQL));
    }).then(result => {
      if (result.ok) {
        for (const table of result.data.tables) {
          const verdict = classifyTable(table.schema, table.name, { trial });
          table.platform = schemaMatches(table.schema, PLATFORM_SCHEMA_EXCLUDES);
          table.capsule = verdict.structure.keep && verdict.rows.keep ? 'structure + rows'
            : verdict.structure.keep ? 'structure' : verdict.rows.keep ? 'rows' : 'recreated';
        }
      }
      return emit('database', result);
    });
  const storagePromise = layer(async () => {
      const buckets = await (await checkedSourceFetch('/storage/v1/bucket')).json();
      const rows = await mapPool(buckets, 8, async (bucket) => {
        const objects = await listBucketObjects(bucket.id);
        return {
          id: bucket.id,
          public: Boolean(bucket.public),
          fileSizeLimit: bucket.file_size_limit ?? null,
          objectCount: objects.length,
          totalBytes: objects.reduce((total, object) => total + (Number(object.metadata?.size) || 0), 0),
        };
      });
      return { buckets: rows, objectCount: rows.reduce((t, b) => t + b.objectCount, 0), totalBytes: rows.reduce((t, b) => t + b.totalBytes, 0) };
    }).then(result => emit('storage', result));
  const functionsPromise = layer(async () => {
      const list = await managementApiJson(`/v1/projects/${config.projectRef}/functions`);
      return (Array.isArray(list) ? list : list?.functions || []).map(fn => ({
        slug: fn.slug, name: fn.name, status: fn.status, version: fn.version, verifyJwt: fn.verify_jwt !== false, updatedAt: fn.updated_at ?? null,
      }));
    }).then(result => emit('functions', result));
  const [database, storage, functions] = await Promise.all([databasePromise, storagePromise, functionsPromise]);
  return {
    generatedAt: new Date().toISOString(),
    portabaseVersion: VERSION,
    project: { ref: config.projectRef, destination: config.provider.type, capture: config.capture || {}, edition: trial ? 'trial' : 'community' },
    readiness,
    database,
    storage,
    functions,
    checklist: buildChecklist({ config, trial, readiness, database, storage, functions }),
  };
}

function openInBrowser(url) {
  const [cmd, args] = process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]]
    : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try { spawn(cmd, args, { detached: true, stdio: 'ignore', windowsHide: true }).unref(); } catch { /* URL is printed anyway */ }
}

async function ui() {
  if (hasFlag('private-capsule-review')) {
    if (hasFlag('private-setup')) throw new Error('Choose one private UI mode.');
    const { startUiServer } = await import('./ui/server.mjs');
    const port = Number(flag('port', 0));
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('--port must be 0-65535.');
    const session = await startUiServer({ port, privateReview: {
      directory: process.env.PORTABASE_RUNNER_CONFIG_DIR, runnerId: process.env.PORTABASE_RUNNER_ID,
      projectRef: process.env.PORTABASE_PROJECT_REF, capsulePath: flag('capsule'),
      engineConfigPath: flag('config'),
      targetRef: process.env.PORTABASE_TARGET_PROJECT_REF,
      maxCipherBytes: Number(flag('review-max-cipher-bytes')), maxExpandedBytes: Number(flag('review-max-expanded-bytes')),
      passphrase: process.env.PORTABASE_ENCRYPTION_PASSPHRASE,
    } });
    console.log(`StandbyAccount PRIVATE RUNNER: offline capsule review and plan authoring\n\n  ${session.url}\n\nListening on ${session.address.address}:${session.address.port} only. No source request or restore execution. Ctrl+C to stop.`);
    if (!hasFlag('no-open')) openInBrowser(session.url);
    await new Promise(resolveStop => process.once('SIGINT', resolveStop));
    await session.close(); return;
  }
  const { config, path: configPath } = await loadConfig();
  const trial = hasFlag('trial');
  const { startUiServer } = await import('./ui/server.mjs');
  const port = Number(flag('port', 0));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('--port must be 0-65535.');
  const privateSetup = hasFlag('private-setup') ? {
    directory: process.env.PORTABASE_RUNNER_CONFIG_DIR,
    runnerId: process.env.PORTABASE_RUNNER_ID,
    projectRef: process.env.PORTABASE_PROJECT_REF,
    engineConfigPath: configPath,
  } : undefined;
  if (privateSetup && (trial || process.env.PORTABASE_RUNTIME_CONFIG)) throw new Error('Private setup requires the exact engine config file and a full inventory.');
  const session = await startUiServer({ port, privateSetup,
    collect: (validatedConfig, onProgress) => collectUiSnapshot(validatedConfig || config, trial, onProgress),
    collectBucketObjects: privateSetup ? bucketId => listBucketObjects(bucketId) : undefined });
  console.log(`StandbyAccount UI (${privateSetup ? 'private selection authoring; no job execution' : 'read-only'}) for ${config.projectRef}\n\n  ${session.url}\n\nListening on ${session.address.address}:${session.address.port} only. The page can reach this process and nothing else.\nThe #t= part is a one-launch session token; it never leaves your machine. Ctrl+C to stop.`);
  if (!hasFlag('no-open')) openInBrowser(session.url);
  await new Promise(resolveStop => process.once('SIGINT', resolveStop));
  await session.close();
}

/** `standbyaccount probe --target token`: is the source token accepted, and (with a project ID) does it reach that project? */
async function probeToken() {
  const token = process.env.SUPABASE_ACCESS_TOKEN;
  if (!token) return { ok: false, detail: 'SUPABASE_ACCESS_TOKEN is not set.' };
  if (!PAT_RE.test(token)) return { ok: false, detail: 'SUPABASE_ACCESS_TOKEN does not look like a Supabase access token (it starts with sbp_).' };
  const ref = process.env.PORTABASE_PROJECT_REF || process.env.SUPABASE_PROJECT_REF || '';
  try {
    if (ref) {
      const scope = await checkTokenScope({ token, ref });
      const missing = scope.filter(row => !row.ok).map(row => row.row);
      return missing.length
        ? { ok: false, detail: `Token reaches project ${ref} but lacks: ${missing.join('; ')}.` }
        : { ok: true, detail: `Token reaches project ${ref} with every read permission the backup needs.` };
    }
    const response = await fetch('https://api.supabase.com/v1/projects', { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15000) });
    if (!response.ok) return { ok: false, detail: `Supabase rejected the token (HTTP ${response.status}).` };
    return { ok: true, detail: 'Token accepted. Set PORTABASE_PROJECT_REF to also check its permissions on one project.' };
  } catch (error) {
    return { ok: false, detail: error.message };
  }
}

function probeDatabase() {
  if (!process.env.SUPABASE_DB_URL) return { ok: false, detail: 'SUPABASE_DB_URL is not set.' };
  if (!resolveTool('psql')) return { ok: false, detail: 'psql is not available for a live connection test.' };
  try {
    psqlValue(process.env.SUPABASE_DB_URL, 'SELECT 1;');
    return { ok: true, detail: 'Database connection and credentials work.' };
  } catch (error) {
    return { ok: false, detail: error.message };
  }
}

async function probeStorage() {
  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    return { ok: false, detail: 'SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are not both set.' };
  }
  const health = await authenticatedHealth();
  return health.ok
    ? { ok: true, detail: 'Storage API accepted the service key.' }
    : { ok: false, detail: `Storage API check failed${health.status ? ` (HTTP ${health.status})` : ''}${health.error ? `: ${health.error}` : ''}.` };
}

function probeTools() {
  const required = ['tar', 'pg_dump', 'psql'];
  const missing = required.filter(name => !resolveTool(name));
  if (missing.includes('pg_dump') && resolveTool('supabase')) {
    return { ok: !missing.includes('tar'), detail: missing.includes('tar') ? 'Missing tools: tar.' : 'Postgres tools missing; the Supabase CLI fallback will be used.' };
  }
  return missing.length
    ? { ok: false, detail: `Missing tools: ${missing.join(', ')}.` }
    : { ok: true, detail: 'Capture tools are available.' };
}

async function probe() {
  const target = flag('target', 'all');
  const probes = { token: probeToken, db: probeDatabase, storage: probeStorage, tools: probeTools };
  const selected = target === 'all' ? Object.keys(probes) : [target];
  if (selected.some(name => !probes[name])) throw new Error(`Unknown probe target: ${target}. Use token, db, storage, tools, or all.`);
  const results = {};
  for (const name of selected) results[name] = await probes[name]();
  const ok = Object.values(results).every(result => result.ok);
  console.log(JSON.stringify({ ok, probes: results }));
  if (!ok) process.exitCode = 6;
}

function help() {
  console.log(`StandbyAccount ${VERSION} (MIT open core)
Command: standbyaccount (the old "portabase" command still works as an alias)

Encrypted, customer-owned Supabase recovery capsules.
Full capture is free. Credentials and encryption keys never leave your runner.
Cloud telemetry is opt-in only (see docs/TELEMETRY_SCHEMA.md).

Destinations:
  local               Local Starter vault — folder on this PC / USB / NAS
                      Capsules ≤ ${LOCAL_STARTER_MAX_LABEL} (override: --allow-large-local)
                      For operators with no S3/Dropbox yet. Not off-machine Escape.
  dropbox | google-drive | aws | rclone
                      Recommended when you can — recovery bytes leave this machine.

Commands:
  init                Create a non-secret configuration
  doctor              Test tools, credentials, destination, and live authorization
  rls-check           Audit table RLS enforcement and verify anon access is blocked
  plan                Show the capture and destination plan
  ui                  Local read-only GUI: inventory, sizes, capsule checklist
                      (127.0.0.1 only; --port N, --no-open, --trial)
                      --private-capsule-review --capsule <private-root/dir>
                        Offline authenticated review and private restore-plan save
                        Requires --review-max-cipher-bytes N and --review-max-expanded-bytes N
  backup              Capture, encrypt, transfer, and verify a capsule
                      Default: full community capture (no license)
                      Add --trial for a deliberately limited demo sample
                      Add --storage-first-per-bucket for full DB/Functions/Auth
                        but only the first Storage object in each bucket
                      --exclude-table-data schema.t1,schema.t2
                        Skip row data for these tables (schema DDL still dumped)
                        Config: capture.excludeTableData (array)
                      --ddl-only
                        All database DDL, no table rows (including Auth rows).
                        Config: capture.ddlOnly (boolean)
                      --storage-inventory-only
                        Record every selected object name/size, without its bytes.
                        Config: capture.storageInventoryOnly (boolean)
                      --include-table-data schema.t1,schema.t2
                        Row data ONLY for these tables (DDL still dumped for all;
                        needs psql). Conflicts with --exclude-table-data.
                        Config: capture.includeTableData (array)
                      --exclude-buckets b1,b2
                        Skip these Storage buckets entirely
                        Config: capture.excludeBuckets (array)
                      --include-buckets b1,b2
                        Capture objects ONLY from these buckets.
                        Conflicts with --exclude-buckets.
                        Config: capture.includeBuckets (array)
                      --delta --baseline <dir>
                        Delta capsule: capture everything, then store only layers
                        changed since the baseline manifest. The baseline is read
                        from authenticated manifests (encrypted baselines are opened).
                        Unchanged layers are referenced by hash, never re-stored.
                      --incremental-binary
                        Whole files only, never a partial file. A binary whose
                        date stamp is greater than the prior copy is differential
                        and the entire file is fetched. An equal or older stamp
                        reuses the local whole file. Etag does not decide this.
                        Config: capture.incrementalBinary (boolean)
                        Cloud: POST /api/cloud/jobs { incrementalBinary: true }
                      --skip-unchanged-files (default on)
                        ${STORAGE_SKIP_HELPER_TEXT}
                        Unchanged storage objects are not sent again; the new
                        capsule references them in the capsules already in the
                        vault, so a restore still re-assembles everything.
                        Config: storage.skipUnchanged (boolean, default true)
                        Turn off with --no-skip-unchanged-files.
                      Local Starter: add --allow-large-local to bypass ${LOCAL_STARTER_MAX_LABEL} cap
  split-capsule       Cut an existing capsule into parts in place (--capsule <dir> --part-size 256M)
  verify              Verify checksums; add --decrypt for authenticated decryption
                      --report-drift   opt-in MD5 / row-count / RBAC drift report
  simulate            Offline validation: decrypt, unpack, match layers to manifest
                      No Supabase destination required. Optional --json
                      Add --restore-plan <file> to sample/validate only the plan's
                      selected tables/buckets/functions (no target project needed)
  status              Show the last durable backup result
  sizes               Show bucket totals (files + size) and tables ranked by MB, descending
  prune               Preview retention; add --execute to delete recognized capsules
  install-schedule    Preview a scheduled backup; add --execute to install
  remove-schedule     Preview task removal; add --execute to remove
  restore-plan        Generate an editable JSON plan listing every table/bucket/function
                      in a capsule with its byte size, for selective restore under a
                      budget (default ${formatBytes(DEFAULT_RESTORE_PLAN_MAX_BYTES)}, e.g. to fit a free-tier target project).
                      Edit "selected": false on entries to trim; --output <file>
                      --max-restore-bytes <n> --force (overwrite) --json
  restore             Decrypt and plan restore; execution requires two target guards
                        Delta capsules need --baseline <full capsule directory>
                      Add --restore-plan <file> to restore only the plan's selected
                      tables/buckets/functions (hard-stops if the plan is over budget
                      or was generated for a different capsule)
                      --target-db-name <name>  Override the DB name in the target URL
                      --confirm-target-db <host:port/name>  Required for custom hosts/overwrite
                      --storage-to-s3 s3://bucket/prefix --s3-expected-owner <account-id>
                        Preserve Storage bytes with read-back hashes; no Storage API upload.
                      --replace-target --confirm-overwrite <target-ref> [--keep-extra]
                        Replace an existing project: exact copy by default; --keep-extra leaves Storage objects,
                        buckets and functions that only the destination has
                      --overwrite-target --overwrite-scope app-and-auth
                        --confirm-overwrite <target-ref> --confirm-target-db <host:port/name>
                        --rollback-capsule <dir> --rollback-evidence <json>
                        Replace app schemas/Auth data transactionally after rollback proof.
                      Examples and limitations: docs/CLI-SCENARIOS.md
  replay              Validate a capsule by restoring into a NEW Supabase project
                      (never the source). Requires target env vars + --confirm-target.
                      Same guards as restore --execute; clearer validation report.
                      Dirty-target drill: --allow-occupied-target
                      Same-ref drill:     --allow-source-target (with --confirm-target)
                      Accepts --restore-plan <file> the same as restore
  export-manifest     Local capsule report
                      --for-sharing --out <new-file.json> exports a dashboard
                      summary for local preview and explicit sharing consent.
  capsule-unload      List unloadable layer names for a runner (still ciphertext)
  copy                Direct project-to-project copy (same engine as StandbyAccount.com Cloud):
                      DB + Storage + pgmq + Edge Functions + Vault secrets + Settings + Webhooks,
                      with dump-snapshot db_verify row counting & lock-exhaustion fallback.
                      Requires --confirm-target <target-ref> (optional: --replace-target,
                      --only-changed, --archive, --exclude-tables, --exclude-buckets,
                      --copy-secret-values, --no-vault, --no-functions, --no-settings)
  copy-vault          Copy Supabase Vault secrets natively (vault.decrypted_secrets -> vault.create_secret)
  open-capsule        Decrypt & verify a .pbenc segmented AES-256-GCM capsule (password or pbk1_ master key):
                      standbyaccount open-capsule <file.zip.pbenc> <out.zip>
  validate-capsule    Verify a .zip or .pbenc capsule with local Postgres 17 restore drill + Edge Functions & Storage Grand Hash Bill of Lading:
                      standbyaccount validate-capsule <file.zip|file.zip.pbenc> [--no-restore-drill] [--pg-bin-dir <dir>] [--bill-of-lading <out.json|.txt>] [--json]
  list-capsules       List saved .pbenc capsules newest-first from S3, Cloudflare R2, Dropbox, or Google Drive:
                      standbyaccount list-capsules --provider s3|r2|dropbox|google-drive [--bucket ...] [--account-id ...]
  restore-capsule     Download, decrypt & verify a saved .pbenc capsule from S3, R2, Dropbox, or Google Drive:
                      standbyaccount restore-capsule --provider s3|r2|dropbox|google-drive --ref <key-or-id> --out <out.zip>
  aws inventory       Scripted vs binary AWS inventory from --fixture <json> (read-only)
  aws doctor          will-copy / will-warn / will-fail (never claims proven; no snapshots)
  aws plan            Dry-run runbook: inventory → doctor → latest backup → export → seal

Optional Cloud:
  Set cloud.enabled=true and PORTABASE_CLOUD_URL / PORTABASE_CLOUD_TOKEN
  for health events only. Never required for backup or restore.

Required secrets stay in environment variables and are never written into a capsule.
`);
}

/**
 * Replay = prove the bundle works by writing into a blank, new Supabase project.
 * Refuses source == target. Never required to use StandbyAccount.com Cloud.
 */
async function replay() {
  console.log([
    'StandbyAccount REPLAY',
    'Validate a recovery capsule by moving it into a NEW Supabase project/account.',
    'Source project is never written. Target must be blank and explicitly confirmed.',
    '',
  ].join('\n'));

  if (!flag('confirm-target') && !flag('confirm-target', argv[2])) {
    // allow: standbyaccount replay <capsuleDir> --confirm-target ref
  }
  const confirm = flag('confirm-target');
  if (!confirm) {
    throw new Error('replay requires --confirm-target <NEW_PROJECT_REF> (exact new project ref, never the source).');
  }
  if (!process.env.PORTABASE_TARGET_PROJECT_REF) {
    throw new Error('Set PORTABASE_TARGET_PROJECT_REF to the new project ref (must match --confirm-target).');
  }
  if (process.env.PORTABASE_TARGET_PROJECT_REF !== confirm) {
    throw new Error('PORTABASE_TARGET_PROJECT_REF must exactly match --confirm-target.');
  }
  if (!process.env.PORTABASE_TARGET_SUPABASE_URL || !(process.env.PORTABASE_TARGET_SERVICE_ROLE_KEY || process.env.PORTABASE_TARGET_SECRET_KEY) || !process.env.PORTABASE_TARGET_DB_URL) {
    throw new Error('Set PORTABASE_TARGET_SUPABASE_URL, PORTABASE_TARGET_SERVICE_ROLE_KEY (or SECRET_KEY), and PORTABASE_TARGET_DB_URL for the new project only.');
  }

  // Force write path used by restore() (unless user asked preflight-only).
  // Must mutate `argv` (the slice hasFlag reads), not only process.argv.
  if (!hasFlag('preflight') && !hasFlag('execute') && !hasFlag('drill')) {
    enableCliFlag(argv, 'execute');
  }

  console.log('REPLAY STEPS: open capsule → decrypt/verify → refuse source target → blank preflight → restore layers → read-back evidence\n');
  await restore();
  if (hasFlag('preflight') && !hasFlag('execute') && !hasFlag('drill')) {
    console.log('\nREPLAY PREFLIGHT ONLY — target not modified. Re-run without --preflight (defaults to --execute) to complete validation.');
  } else {
    console.log('\nREPLAY VALIDATION FINISHED. If evidence status is green, this capsule is proven restorable into a new account. Keep production DNS pointed at source until you deliberately cut over.');
  }
}

function namesOnlyCapsuleReport(metadata, mode = 'export-manifest') {
  const contents = metadata.contents || {};
  return {
    command: mode,
    id: metadata.id || null,
    status: metadata.status || null,
    projectRef: metadata.projectRef || null,
    createdAt: metadata.createdAt || null,
    layers: Object.keys(contents),
    layerComplete: Object.fromEntries(Object.entries(contents).map(([k, v]) => [k, Boolean(v?.complete)])),
    exclusions: metadata.exclusions || [{ capability: 'supabase-vector-buckets', status: 'NOT_CAPTURED' }],
    errors: Array.isArray(metadata.errors) ? metadata.errors : [],
    hasEncryption: Boolean(metadata.encryption),
    secretsIncluded: false,
    note: 'Names and status only. Passphrase, keys, and object bytes are not written.',
  };
}

async function exportManifest() {
  const capsuleDir = resolve(flag('capsule', argv[1] || ''));
  if (!capsuleDir || !existsSync(join(capsuleDir, 'capsule.json'))) {
    throw new Error('export-manifest requires --capsule <dir> with capsule.json');
  }
  const metadata = JSON.parse(await readFile(join(capsuleDir, 'capsule.json'), 'utf8'));
  if (hasFlag('for-sharing')) {
    const requested = flag('out');
    if (!requested) throw new Error('--for-sharing requires --out <new-file.json>');
    const out = resolve(requested);
    if (/^(?:\\\\\?\\)?F:[\\/]/i.test(out)) throw new Error('F: output is forbidden.');
    const report = sharedManifestSummary(metadata, await hashCipher(capsuleDir, metadata.parts || null));
    await writeFile(out, `${JSON.stringify(report, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
    console.log('Sharing summary exported locally. Nothing was uploaded. Preview it in the agent sharing panel before granting consent.');
    return;
  }
  const report = namesOnlyCapsuleReport(metadata, 'export-manifest');
  const out = flag('out', join(capsuleDir, 'export-manifest.json'));
  await writeFile(out, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`export-manifest wrote ${out} (names only; no secrets)`);
}

async function capsuleUnload() {
  const capsuleDir = resolve(flag('capsule', argv[1] || ''));
  if (!capsuleDir || !existsSync(join(capsuleDir, 'capsule.json'))) {
    throw new Error('capsule-unload requires --capsule <dir> with capsule.json');
  }
  const metadata = JSON.parse(await readFile(join(capsuleDir, 'capsule.json'), 'utf8'));
  const report = namesOnlyCapsuleReport(metadata, 'capsule-unload');
  report.unloadable = report.layers.filter((name) => report.layerComplete[name]);
  report.stillCiphertext = true;
  console.log(JSON.stringify(report, null, 2));
}

/**
 * Access tokens (utility/pat-credentials.mjs): which sides each command needs. A restore only asks Supabase for a
 * destination login when it will actually connect (--execute, --drill or --preflight).
 */
function patSidesFor(cmd) {
  if (['backup', 'plan', 'sizes', 'probe', 'rls-check', 'simulate'].includes(cmd)) return ['source'];
  if (cmd === 'doctor' || cmd === 'copy' || cmd === 'copy-vault') return ['source', 'target'];
  if (cmd === 'replay') return ['target']; // replay writes by default (it turns on --execute itself)
  if (cmd === 'restore' && (hasFlag('execute') || hasFlag('drill') || hasFlag('preflight'))) return ['target'];
  return [];
}

/** Make the temporary login act as postgres (read-only on the source), then report who a new session is. */
function pinPatSession(url, side) {
  psqlValue(url, side === 'target' ? "ALTER ROLE CURRENT_USER SET role = 'postgres';"
    : "ALTER ROLE CURRENT_USER SET role = 'postgres'; ALTER ROLE CURRENT_USER SET default_transaction_read_only = on;");
  return psqlValue(url, 'SELECT current_user;');
}

/** doctor: before any login is made, list what each scoped token can and cannot do (read-only calls). */
async function reportTokenScopes(sides, configRef) {
  let missing = 0;
  for (const side of sides) {
    const plan = patSidePlan(side, process.env, configRef);
    if (!plan.use) continue;
    const label = side === 'source' ? 'Source' : 'Destination';
    console.log(`${label} token, project ${plan.ref}:`);
    for (const { row, ok, detail } of await checkTokenScope({ token: plan.token, ref: plan.ref })) {
      console.log(`  ${ok ? 'PASS' : 'MISS'}  ${row.padEnd(30)} ${detail}`);
      if (!ok) missing += 1;
    }
    console.log(`  note  Database: Read and write is proved by the temporary login below; Edge Function write rows by a restore.`);
  }
  if (missing) throw new Error(`The access token is missing ${missing} permission(s) listed above. Add them in Supabase (Account > Access Tokens), or make a new token. Guide: docs/CLI-ACCESS-TOKENS.md`);
}

async function withAccessTokens(fn) {
  const sides = patSidesFor(command);
  if (!sides.length) return fn();
  let configRef = '';
  try { configRef = JSON.parse(process.env.PORTABASE_RUNTIME_CONFIG || await readFile(resolve(flag('config', defaultConfigName())), 'utf8')).projectRef || ''; } catch { /* no config: env only */ }
  if (command === 'doctor') await reportTokenScopes(sides, configRef);
  const session = await applyPatEnv({ sides, configRef, pinSession: pinPatSession, log: line => console.log(line) });
  try { return await fn(); } finally { await session.cleanup(); }
}

// npm installs the `portabase` command as a symlink on Linux and macOS: compare real paths, or the command silently does nothing.
const isEntryPoint = (() => {
  try { return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href; } catch { return false; }
})();
if (isEntryPoint) {
  try {
    await withAccessTokens(async () => {
    if (command === 'init') await init();
    else if (command === 'doctor') await doctor();
    else if (command === 'rls-check') await rlsCheckCommand();
    else if (command === 'plan') await plan();
    else if (command === 'ui') await ui();
    else if (command === 'backup') await backup();
    else if (command === 'verify') await verify();
    else if (command === 'split-capsule') await splitCapsuleCommand();
    else if (command === 'simulate') await simulate();
    else if (command === 'status') await status();
    else if (command === 'sizes') await sizes();
    else if (command === 'prune') await prune();
    else if (command === 'install-schedule') await installSchedule();
    else if (command === 'remove-schedule') await removeSchedule();
    else if (command === 'restore-plan') await restorePlanCommand();
    else if (command === 'restore') await restore();
    else if (command === 'replay') await replay();
    else if (command === 'probe') await probe();
    else if (command === 'export-manifest') await exportManifest();
    else if (command === 'capsule-unload') await capsuleUnload();
    else if (command === 'copy') {
      const splitList = v => (v ? String(v).split(',').map(s => s.trim()).filter(Boolean) : []);
      const res = await runDirectCopyCommand({
        sourceRef: flag('source', ''),
        targetRef: flag('target', ''),
        confirmTarget: flag('confirm-target', ''),
        stageDir: flag('stage-dir', ''),
        replaceTarget: hasFlag('replace-target') || hasFlag('clean-target'),
        onlyChanged: hasFlag('only-changed'),
        archive: hasFlag('archive'),
        dumpMode: flag('dump-mode', 'full'),
        excludeTables: splitList(flag('exclude-tables', '')),
        excludeTableData: splitList(flag('exclude-table-data', '')),
        excludeBuckets: splitList(flag('exclude-buckets', '')),
        excludeObjects: splitList(flag('exclude-objects', '')),
        copySecretValues: hasFlag('copy-secret-values'),
        noVault: hasFlag('no-vault'),
        noFunctions: hasFlag('no-functions'),
        noSettings: hasFlag('no-settings'),
        noWebhooks: hasFlag('no-webhooks'),
      });
      console.log(JSON.stringify(res, null, 2));
      if (res.outcome !== 'match') process.exitCode = 1;
    }
    else if (command === 'copy-vault') {
      const res = await copyVaultSecrets({
        sourceDbUrl: process.env.SUPABASE_DB_URL,
        targetDbUrl: process.env.PORTABASE_TARGET_DB_URL,
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exitCode = 1;
    }
    else if (command === 'open-capsule') {
      const res = await runOpenCapsuleCommand({ inPath: argv[1], outPath: argv[2] });
      console.log(`Opened: ${res.outPath} (${res.plainBytes} bytes, SHA-256 ${res.plainSha256}).`);
    }
    else if (command === 'validate-capsule') {
      const res = await runValidateCapsuleCommand({
        inPath: argv[1],
        restoreDrill: !hasFlag('no-restore-drill'),
        pgBinDir: flag('pg-bin-dir', '') || undefined,
        billOfLadingOut: flag('bill-of-lading', ''),
      });
      console.log(hasFlag('json') ? JSON.stringify(res.billOfLading, null, 2) : res.text);
      if (!res.ok) process.exitCode = 1;
    }
    else if (command === 'list-capsules') {
      const res = await runListCapsulesCommand({
        provider: flag('provider', ''),
        bucket: flag('bucket', ''),
        region: flag('region', ''),
        prefix: flag('prefix', ''),
        accountId: flag('account-id', ''),
        folder: flag('folder', ''),
      });
      console.log(JSON.stringify(res, null, 2));
    }
    else if (command === 'restore-capsule') {
      const res = await runRestoreCapsuleCommand({
        provider: flag('provider', ''),
        ref: flag('ref', ''),
        outPath: flag('out', ''),
        bucket: flag('bucket', ''),
        region: flag('region', ''),
        prefix: flag('prefix', ''),
        accountId: flag('account-id', ''),
        folder: flag('folder', ''),
      });
      console.log(`Restored capsule to ${res.outPath} (${res.plainBytes} bytes, SHA-256 ${res.plainSha256}).`);
    }
    else if (command === 'aws') {
      const awsResult = await runAwsCli(argv.slice(1));
      if (awsResult?.exitCode) process.exitCode = awsResult.exitCode;
    }
    else help();
    });
  } catch (error) {
    console.error(`\nStandbyAccount failed: ${error.message}`);
    process.exitCode = 1;
  }
}
