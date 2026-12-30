#!/usr/bin/env node
/**
 * Enclave entrypoint: the Nitro counterpart of cloud/enclave-job/main.mjs.
 * It runs the SAME runEnclaveJob with platform dependencies swapped --
 * Nitro attestation instead of Google tokens, a KMS-envelope job secret
 * instead of Secret Manager, and the DNS-alias + tunnel network from
 * network.mjs instead of a VM NIC. Everything above this seam (sealed
 * handoff, fanout copy, capsule build) is the existing copier, unchanged.
 *
 * Fail-closed boundaries kept from the Google image: Postgres CA required,
 * job secret only ever in memory, and Google-bundle-gated options
 * (schedule bundles, selection store, manifests) are refused until their
 * AWS KMS/S3 store lands -- the launcher also refuses them up front.
 */
import { connect } from 'node:net';
import { pathToFileURL } from 'node:url';
import { KMSClient } from '@aws-sdk/client-kms';
import { S3Client } from '@aws-sdk/client-s3';
import { runEnclaveJob, logLine, parseJobSecret } from '../../enclave-job/job.mjs';
import { SOURCE_INVENTORY_SQL, SOURCE_LISTS_SQL, TARGET_BLANK_SQL } from '../../enclave-job/sealed-copy.mjs';
import { resolveSignInEndpoints } from '../../enclave-job/signin-copy.mjs';
import { preflightSignIns } from '../../enclave-job/signin-preflight.mjs';
import { awaitPick, postInventory, postReply, postRunLog, receiveSecrets } from '../../confidential/key-handoff-runner.mjs';
import { dumpDatabase, readSourceValue, runFanoutCopy, writeTargetExtensions } from '../../runner/fanout-copy.mjs';
import { createStorageReader, stageStorage } from '../../runner/fanout-storage.mjs';
import { listFunctions, listSecrets, runCli } from '../../runner/edge-functions.mjs';
import { provisionSelfHost, reopenSelfHost } from '../../runner/selfhost/provision.mjs';
import { exchangeRunnerStorageOAuth, fetchStorageVaultQuota, refreshRunnerStorageOAuth } from '../../runner/storage-oauth.mjs';
import { buildCapsule } from '../../runner/capsule-build.mjs';
import { pinSessionDefaults, sessionIdentity, supabaseCaFromEnv } from '../../../netlify/shared/copy-db.mjs';
import { onControlMessages, sendControl } from '../lib/control.mjs';
import { generateRecipientKeyPair, openJobEnvelope } from '../lib/job-envelope.mjs';
import { createEnclaveManagedVaultClient } from '../lib/managed-vault.mjs';
import { AWS_KMS_ARN_RE, createNitroBundleStore } from '../lib/schedule-store.mjs';
import { assertTunnelUp, createEnclaveNetwork } from './network.mjs';
import { nitroTokenProvider, requestAttestation } from './nsm.mjs';

const fail = code => Object.assign(new Error(code), { code });

/** Connect to the parent control channel and wait for named replies. */
export function connectControl({ port = 5000, host = '127.0.0.1', connectImpl = connect, timeoutMs = 120_000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = connectImpl({ host, port });
    const waiters = new Map();
    const take = type => new Promise((res, rej) => {
      const timer = setTimeout(() => rej(fail('control_timeout')), timeoutMs);
      waiters.set(type, message => { clearTimeout(timer); res(message); });
    });
    onControlMessages(socket, message => {
      const waiter = waiters.get(message.type);
      if (waiter) { waiters.delete(message.type); waiter(message); }
    }, () => reject(fail('control_protocol_failed')));
    socket.once('error', () => reject(fail('control_unavailable')));
    socket.once('connect', () => resolve({
      socket,
      take,
      send: message => sendControl(socket, message),
      async request(message, replyType) {
        const pending = take(replyType);
        sendControl(socket, message);
        return pending;
      },
    }));
  });
}

/** Refuse Google-only manifests or legacy Google KMS bundle references on Nitro. */
export function refusalForJob(job) {
  const options = job?.options || {};
  if (options.manifest) return 'nitro_bundles_not_yet';
  if (options.schedule && !AWS_KMS_ARN_RE.test(options.schedule.kmsKey || '')) return 'nitro_bundles_not_yet';
  if (options.selectionStore && !AWS_KMS_ARN_RE.test(options.selectionStore.kmsKey || '')) return 'nitro_bundles_not_yet';
  return null;
}

export async function runSupervisor({
  env = process.env,
  control = null,
  network = null,
  requestAttestationImpl = requestAttestation,
  makeKms = ({ region, credentials }) => new KMSClient({ region, credentials }),
  makeS3 = ({ region, credentials }) => new S3Client({ region, credentials }),
  runJob = runEnclaveJob,
  log = console.log,
} = {}) {
  const jobIdHint = env.PB_JOB_ID || '';
  // 1) Network first: DNS aliasing + forwarders must exist before KMS is dialed.
  const net = network || createEnclaveNetwork({ tunnelBridgePort: Number(env.PB_TUNNEL_PORT || 5001), log: entry => log(logLine(entry)) });
  await net.start();
  await assertTunnelUp({ tunnelBridgePort: Number(env.PB_TUNNEL_PORT || 5001) });

  // 2) Control: hello -> job envelope; credentials on request.
  const channel = control || await connectControl({ port: Number(env.PB_CONTROL_PORT || 5000) });
  const announced = await channel.request({ type: 'hello', jobId: jobIdHint || 'unknown' }, 'job-envelope');
  const jobId = announced.jobId;
  channel.send({ type: 'progress', phase: 'boot', code: 'network_ready' });
  const credMessage = await channel.request({ type: 'role-credentials-request' }, 'role-credentials');
  const credentials = credMessage.credentials;
  if (!credentials?.accessKeyId) throw fail('role_credentials_unavailable');

  // The AWS SDKs the copier uses downstream (S3 vaults) read the standard env chain.
  const jobEnv = {
    ...env,
    PB_JOB_ID: jobId,
    PB_PROJECT_NUMBER: String(env.PB_AWS_ACCOUNT_ID || '899867382621'),
    AWS_REGION: announced.region,
    AWS_ACCESS_KEY_ID: credentials.accessKeyId,
    AWS_SECRET_ACCESS_KEY: credentials.secretAccessKey,
    AWS_SESSION_TOKEN: credentials.sessionToken,
  };

  // 3) Attested KMS decrypt of the envelope -> job secret, memory only.
  const recipient = generateRecipientKeyPair();
  const attestationDocument = await requestAttestationImpl({
    nonce: new TextEncoder().encode(jobId),
    userData: new TextEncoder().encode('pb-nitro-job-secret'),
    publicKey: recipient.publicKeyDer,
  });
  const kms = makeKms({ region: announced.region, credentials: {
    accessKeyId: credentials.accessKeyId, secretAccessKey: credentials.secretAccessKey, sessionToken: credentials.sessionToken,
  } });
  const secretText = await openJobEnvelope({ kms, envelope: announced.envelope, attestationDocument, privateKey: recipient.privateKey });
  channel.send({ type: 'progress', phase: 'attest', code: 'kms_envelope_opened' });
  const job = parseJobSecret(secretText, jobId);
  const refusal = refusalForJob(job);
  if (refusal) {
    channel.send({ type: 'failed', code: refusal });
    throw fail(refusal);
  }

  // 4) Run the existing copier job with Nitro platform dependencies.
  const tokenProvider = nitroTokenProvider({ requestAttestationImpl });
  const ca = supabaseCaFromEnv(jobEnv);
  const awsCreds = { accessKeyId: credentials.accessKeyId, secretAccessKey: credentials.secretAccessKey, sessionToken: credentials.sessionToken };
  const bundleStore = createNitroBundleStore({
    makeKms: ({ region }) => makeKms({ region, credentials: awsCreds }),
    makeS3: ({ region }) => makeS3({ region, credentials: awsCreds }),
    requestAttestationImpl,
    jobId,
    defaultRegion: 'us-east-1',
  });
  const managedVault = job.options?.managedVault
    ? createEnclaveManagedVaultClient({
      s3: makeS3({ region: job.options.managedVault.region, credentials: awsCreds }),
      bucket: job.options.managedVault.bucket,
      region: job.options.managedVault.region,
      prefix: job.options.managedVault.prefix,
      pcr0: announced.pcr0 || env.PB_NITRO_PCR0 || '',
    })
    : null;
  const code = await runJob({
    env: jobEnv,
    requirePgCa: true,
    bundleStore,
    log: line => {
      log(line);
      try {
        const parsed = typeof line === 'string' ? JSON.parse(line) : line;
        if (parsed && typeof parsed.event === 'string') {
          channel.send({ type: 'progress', phase: typeof parsed.phase === 'string' ? parsed.phase : 'run', code: parsed.event });
        }
      } catch { /* ignore non-JSON lines */ }
    },
    getDefaultToken: async () => tokenProvider('pb-nitro-default', []),
    getAttestationToken: (audience, nonces) => tokenProvider(audience, nonces),
    // Smoke callback auth on Nitro is the attestation token itself; the
    // launcher's /result verifies it (no Google ID token exists here).
    getIdToken: audience => tokenProvider(audience, []),
    exchangeToken: async () => 'nitro-attested',
    accessSecret: async (_token, version) => {
      if (String(version).includes(`pb-job-${jobId}`)) return secretText;
      throw fail('secret_access_failed');
    },
    runCopy: runFanoutCopy,
    receiveSealed: args => receiveSecrets({
      ...args, tokenProvider, timeoutMs: 10 * 60_000,
      validate: secrets => { if (secrets?.v !== 1 && secrets?.v !== 2) throw fail('invalid_sealed_copy'); },
    }),
    listSource: async dbUrl => JSON.parse(await readSourceValue(dbUrl, SOURCE_LISTS_SQL)),
    checkTarget: async dbUrl => JSON.parse(await readSourceValue(dbUrl, TARGET_BLANK_SQL)),
    readValue: readSourceValue,
    writeExtensions: writeTargetExtensions,
    provision: provisionSelfHost,
    reopen: reopenSelfHost,
    capsule: {
      exchange: exchangeRunnerStorageOAuth,
      refresh: refreshRunnerStorageOAuth,
      quota: fetchStorageVaultQuota,
      managedVault,
      build: ({ source, token, stageDir, cli, onPhase, options }) => buildCapsule({
        source: { dbUrl: source.dbUrl, ref: source.ref },
        storage: createStorageReader({ url: source.storageUrl, key: source.storageKey }),
        functions: token ? { list: () => listFunctions({ token, ref: source.ref }),
          download: (slug, dir) => runCli({ cli, cwd: dir, token, what: 'functions_download', args: ['functions', 'download', slug, '--project-ref', source.ref, '--use-api'] }) } : null,
        secretNames: token ? async () => (await listSecrets({ token, ref: source.ref })).map(s => s.name ?? s).filter(n => typeof n === 'string') : null,
        stageDir, options, onPhase, deps: { dumpDatabase, stageStorage } }),
    },
    resolveSignIn: ({ sides, refs, client, targetClient }) => resolveSignInEndpoints({ sides, refs, client, targetClient, ca,
      checkSession: dbUrl => sessionIdentity(dbUrl, { ca }),
      prepareSession: (dbUrl, side) => pinSessionDefaults(dbUrl, { side, ca }),
      preflight: preflightSignIns }),
    postReply,
    postRunLog,
    listInventory: async dbUrl => JSON.parse(await readSourceValue(dbUrl, SOURCE_INVENTORY_SQL)),
    postInventory,
    awaitPick,
    fetchImpl: globalThis.fetch,
  });
  channel.send({ type: code === 0 ? 'finished' : 'failed', code: code === 0 ? 'ok' : 'job_failed' });
  await net.stop();
  return code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runSupervisor().then(code => { process.exitCode = code; }, error => {
    console.log(logLine({ event: 'error', code: typeof error?.code === 'string' ? error.code : 'supervisor_crashed' }));
    process.exitCode = 1;
  });
}
