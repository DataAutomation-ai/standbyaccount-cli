#!/usr/bin/env node
/**
 * Container entrypoint for the Confidential Space copy workload. See job.mjs.
 * PB_PROJECT_NUMBER is baked into the image at build time (it is part of the
 * reviewed digest); PB_JOB_ID is the only launch-time override the launch
 * policy allows.
 */
import { readFile } from 'node:fs/promises';
import { getAttestationToken } from '../confidential/attestation.mjs';
import { accessSecretVersion, exchangeAttestationToken } from '../confidential/release-secret.mjs';
import { awaitPick, postInventory, postReply, postRunLog, receiveSecrets } from '../confidential/key-handoff-runner.mjs';
import { dumpDatabase, readSourceValue, runFanoutCopy, writeTargetExtensions } from '../runner/fanout-copy.mjs';
import { createStorageReader, stageStorage } from '../runner/fanout-storage.mjs';
import { listFunctions, listSecrets, runCli } from '../runner/edge-functions.mjs';
import { exchangeRunnerStorageOAuth, fetchStorageVaultQuota, refreshRunnerStorageOAuth } from '../runner/storage-oauth.mjs';
import { buildCapsule } from '../runner/capsule-build.mjs';
import { logLine, metadataIdToken, readDefaultToken, runEnclaveJob } from './job.mjs';
import { SOURCE_INVENTORY_SQL, SOURCE_LISTS_SQL, TARGET_BLANK_SQL } from './sealed-copy.mjs';
import { resolveSignInEndpoints } from './signin-copy.mjs';
import { preflightSignIns } from './signin-preflight.mjs';
import { pinSessionDefaults, sessionIdentity, supabaseCaFromEnv } from '../../netlify/shared/copy-db.mjs';

const ca = supabaseCaFromEnv();

runEnclaveJob({
  env: process.env,
  // Fail closed: every Postgres connection in this image verifies the server certificate (PB_PG_CA, set in the Dockerfile).
  requirePgCa: true,
  getDefaultToken: () => readDefaultToken({ readFile }),
  getAttestationToken: (audience, nonces) => getAttestationToken(audience, nonces),
  getIdToken: audience => metadataIdToken(audience),
  exchangeToken: (token, provider) => exchangeAttestationToken(token, provider),
  accessSecret: (accessToken, version) => accessSecretVersion(accessToken, version),
  runCopy: runFanoutCopy,
  // Sealed copy: keys arrive sealed from the customer's browser (the relay sees ciphertext only).
  receiveSealed: args => receiveSecrets({ ...args, timeoutMs: 10 * 60_000, validate: secrets => { if (secrets?.v !== 1 && secrets?.v !== 2) throw Object.assign(new Error('invalid_sealed_copy'), { code: 'invalid_sealed_copy' }); } }),
  listSource: async dbUrl => JSON.parse(await readSourceValue(dbUrl, SOURCE_LISTS_SQL)),
  // Read-only session on the destination (same helper: default_transaction_read_only).
  checkTarget: async dbUrl => JSON.parse(await readSourceValue(dbUrl, TARGET_BLANK_SQL)),
  // Single read-only values from either database (Database Webhooks check before the restore; the destination reminder before the customer confirms).
  readValue: readSourceValue,
  // The one write before the copy: turn on the extensions the preflight listed (only with the customer's sealed auto-enable choice).
  writeExtensions: writeTargetExtensions,
  // Storage capsules (strategies B, C, D): finish the customer's storage sign-in, check the account, and build the capsule with the copy
  // engine's own dump, Storage staging and the Supabase CLI's function download (cloud/runner/capsule-build.mjs).
  capsule: {
    exchange: exchangeRunnerStorageOAuth,
    // Scheduled capsules: a Dropbox or Google Drive refresh token is swapped for an access token here, at each run (cloud/enclave-job/capsule-job.mjs connectStorage).
    refresh: refreshRunnerStorageOAuth,
    quota: fetchStorageVaultQuota,
    build: ({ source, token, stageDir, cli, onPhase, options }) => buildCapsule({
      source: { dbUrl: source.dbUrl, ref: source.ref },
      storage: createStorageReader({ url: source.storageUrl, key: source.storageKey }),
      functions: token ? { list: () => listFunctions({ token, ref: source.ref }),
        download: (slug, dir) => runCli({ cli, cwd: dir, token, what: 'functions_download', args: ['functions', 'download', slug, '--project-ref', source.ref, '--use-api'] }) } : null,
      secretNames: token ? async () => (await listSecrets({ token, ref: source.ref })).map(s => s.name ?? s).filter(n => typeof n === 'string') : null,
      stageDir, options, onPhase, deps: { dumpDatabase, stageStorage } }),
  },  // Sign-in copy: the customer's live Supabase sign-ins are finished here and used only for the two locked projects.
  resolveSignIn: ({ sides, refs, client, targetClient }) => resolveSignInEndpoints({ sides, refs, client, targetClient, ca,
    checkSession: dbUrl => sessionIdentity(dbUrl, { ca }),
    prepareSession: (dbUrl, side) => pinSessionDefaults(dbUrl, { side, ca }),
    // Early test: every Management API read the copy needs, both projects at once, before anything is made or written.
    preflight: preflightSignIns }),
  // The customer's runner key (sealed back to their browser) and their encrypted run log.
  postReply,
  postRunLog,
  // Object picker (docs/OBJECT-PICKER-PLAN.md): the source list (read-only), sealed to the browser; picks sealed back.
  listInventory: async dbUrl => JSON.parse(await readSourceValue(dbUrl, SOURCE_INVENTORY_SQL)),
  postInventory,
  awaitPick,
  fetchImpl: globalThis.fetch,
}).then(code => { process.exitCode = code; }, () => {
  console.log(logLine({ event: 'error', code: 'job_crashed' }));
  process.exitCode = 1;
});
