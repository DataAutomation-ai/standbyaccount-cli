/**
 * From "customer's cloud credential" to "an empty Supabase the copier can write to", and the Edge Functions afterwards.
 * If anything fails before the copy starts, the server made here is deleted again, so a failed run never leaves the customer paying for an
 * empty server. Once the copy has started, nothing is ever deleted.
 */
import { spawn } from 'node:child_process';
import { mkdir, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { awsSyncRoleFor, isAwsExternalId, isAwsSyncRole, SELF_HOST_MAX_GB, SELF_HOST_PROVIDERS, selfHostServerName } from '../../../src/lib/self-host.js';
import { hashTree, listFunctions, runCli } from '../edge-functions.mjs';
import { computeFunctionsGrandHash } from '../../enclave-job/validation-receipt.mjs';
import { createConnection, makeKeys, restoreKeys } from './connect.mjs';
import { createServer, createSyncLogin } from './providers.mjs';
import { selfHostEndpoint, serverSetupScript } from './setup.mjs';
import { isPublicIpv4 } from '../../nitro/lib/allowlist.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** The runner's own AWS identity, used only to borrow the roles a customer's template made for their one server. Null outside AWS. */
export const runnerIdentity = env => (env.AWS_ACCESS_KEY_ID
  ? { region: env.AWS_REGION, credentials: { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN || null } } : null);

export async function provisionSelfHost({ config, dataBytes, stageDir, runner = null, fetchImpl = globalThis.fetch, note = () => {}, sleep = undefined,
  deps: { keys = makeKeys, server = createServer, connection = createConnection } = {} }) {
  if (!Number.isSafeInteger(dataBytes) || dataBytes < 0) fail('selfhost_size_unknown');
  if (dataBytes > SELF_HOST_MAX_GB * 1e9) fail('selfhost_too_big');
  const cloud = SELF_HOST_PROVIDERS[config.provider].name, dir = join(stageDir, 'selfhost'), opts = sleep ? { sleep } : {};
  const k = await keys(dir);
  // AWS with roles: later syncs come in through the customer's sync role, so no login key is kept.
  const syncRoleArn = config.provider === 'aws' ? awsSyncRoleFor(config.roleArn) : null;
  let made = null, conn = null, started = false, sync = false;
  const giveUp = async () => {
    await conn?.close().catch(() => {});
    await rm(dir, { recursive: true, force: true }).catch(() => {});
    if (!made) return;
    if (await made.remove().catch(() => false)) note(`the new ${cloud} server was deleted again; nothing is left running`);
    else note(`WARNING: the new ${cloud} server ${selfHostServerName(config.ref)} could NOT be deleted. Delete it in your ${cloud} console, or it will keep costing you money.`);
  };
  try {
    note(`creating ${selfHostServerName(config.ref)} at ${cloud} in ${config.region}`);
    try { made = await server({ config, dataBytes, runner, fetchImpl, ...opts, userData: serverSetupScript({ ref: config.ref, loginPublicKey: k.loginPublicKey, hostPrivateKey: k.hostPrivateKey, hostPublicKey: k.hostPublicKey }) }); }
    catch (error) {
      if (error?.leftBehind) note(`WARNING: something named ${selfHostServerName(config.ref)} may still exist at ${cloud}. Check your ${cloud} console and delete it.`);
      if (error?.code === 'selfhost_cloud_permission_refused') note('AWS did not let the runner use the permission. Either the AWS step was not finished, the hour for setup ran out, the permission was deleted, or the account number is wrong. Open the self-hosted setup again and repeat the AWS step.');
      if (error?.monthly) note(`the smallest server that fits costs about $${error.monthly} a month, above the limit you chose`);
      throw error;
    }
    note(`server created at ${made.address}, about $${made.monthly} a month, billed to you by ${cloud}`);
    conn = connection({ dir, address: made.address, hostPublicKey: k.hostPublicKey, ...opts });
    await conn.prepare();
    note('installing Supabase on it (usually 3 to 10 minutes)');
    const secrets = await conn.waitReady();
    await conn.openTunnel();
    note('Supabase is installed and reachable through the encrypted tunnel');
    return {
      endpoint: selfHostEndpoint({ ref: config.ref, ...secrets }), password: secrets.password,
      /** What a sync needs, for the customer's sealed schedule only. The cloud key is not in it and is never kept. */
      saved: () => (syncRoleArn
        ? { provider: 'aws', region: config.region, instanceId: made.serverId, syncRoleArn, externalId: config.externalId, address: made.address, hostPublicKey: k.hostPublicKey, ...secrets }
        : { provider: config.provider, address: made.address, loginPrivateKey: k.loginPrivateKey, hostPublicKey: k.hostPublicKey, ...secrets }),
      /** The schedule was sealed: the login stays for the next sync instead of being removed. */
      keepForSync() { sync = true; },
      copyFunctions: args => copyFunctionsToServer({ ...args, conn, note }),
      /** The copy is about to write: from here on the server is the customer's and is never deleted by us. */
      keep() { started = true; },
      async finish() {
        if (!started) { await giveUp(); return; }
        const revoked = await conn.close({ keepLogin: sync, dropKey: Boolean(sync && syncRoleArn) });
        if (sync && syncRoleArn) note(revoked ? 'the first copy\'s login key was removed from your server. Scheduled syncs come in through your AWS sync role, with a new key each time that AWS honours for 60 seconds. Delete the sync role to stop them' : 'WARNING: the first copy\'s login key could not be removed. On your server, delete the file /etc/ssh/standby/standby.');
        else note(sync ? 'the runner\'s login stays on your server for the scheduled sync. Its key exists only inside your sealed schedule; delete the schedule and it is gone' : revoked ? 'the runner\'s login was removed from your server' : 'WARNING: the runner\'s login could not be removed. On your server, delete the file /etc/ssh/standby/standby.');
        note(`your Supabase is running at ${cloud}, server ${selfHostServerName(config.ref)}, address ${made.address}. Open the server from your ${cloud} console; in /opt/supabase-project, "sudo sh run.sh secrets" shows your passwords and keys.`);
        note(!syncRoleArn ? `you can now delete the ${SELF_HOST_PROVIDERS[config.provider].keyWords} you made for this copy`
          : sync ? 'the setup role has done its one job and AWS refuses it after its hour. Keep the sync role: deleting the stack in AWS removes both and stops the syncs'
            : 'no sync was scheduled, so you can delete the permission stack in AWS now; your server stays');
      },
    };
  } catch (error) { await giveUp(); throw error; }
}

const HOST_KEY_RE = /^ssh-ed25519 [A-Za-z0-9+/=]{60,100}$/;
const SYNC_KEYS = 'address,externalId,hostPublicKey,instanceId,password,provider,region,secretKey,syncRoleArn';
/** The self-hosted side of a sealed schedule, strictly checked. AWS with roles holds no login key, only what is needed to ask for one. */
export function checkSavedSelfHost(v) {
  if (v !== null && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join() === SYNC_KEYS) {
    return v.provider === 'aws' && SELF_HOST_PROVIDERS.aws.regions.includes(v.region) && /^i-[a-f0-9]{17}$/.test(v.instanceId)
      && isAwsSyncRole(v.syncRoleArn) && isAwsExternalId(v.externalId) && isPublicIpv4(v.address) && HOST_KEY_RE.test(v.hostPublicKey)
      && /^[A-Za-z0-9_-]{16,128}$/.test(v.password) && /^sb_secret_[A-Za-z0-9_-]{16,128}$/.test(v.secretKey) ? { ...v } : fail('schedule_bundle_invalid');
  }
  const ok = v !== null && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join() === 'address,hostPublicKey,loginPrivateKey,password,provider,secretKey'
    && Object.hasOwn(SELF_HOST_PROVIDERS, v.provider) && isPublicIpv4(v.address) && HOST_KEY_RE.test(v.hostPublicKey)
    && /^-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]{100,1000}-----END OPENSSH PRIVATE KEY-----\n$/.test(v.loginPrivateKey)
    && /^[A-Za-z0-9_-]{16,128}$/.test(v.password) && /^sb_secret_[A-Za-z0-9_-]{16,128}$/.test(v.secretKey);
  return ok ? { ...v } : fail('schedule_bundle_invalid');
}

/** A later sync into the server an earlier run made. Creates nothing, deletes nothing, and never removes its own login. */
export function reopenSelfHost({ ref, saved, stageDir, runner = null, fetchImpl = globalThis.fetch, note = () => {}, deps: { keys = restoreKeys, newKeys = makeKeys, connection = createConnection, login = createSyncLogin } = {} }) {
  const s = checkSavedSelfHost(saved), dir = join(stageDir, 'selfhost');
  // The role is named after its server: a saved role for another server is never used on this one.
  if (s.syncRoleArn && !isAwsSyncRole(s.syncRoleArn, ref)) fail('schedule_bundle_invalid');
  let conn = null;
  return {
    endpoint: selfHostEndpoint({ ref, ...s }), password: s.password, saved: () => ({ ...s }), keep() {}, keepForSync() {},
    /** Old and new data are on the disk together until the update commits, so twice the database (and a little) must be free. */
    async connect({ dbBytes }) {
      let authorize = null;
      if (s.syncRoleArn) authorize = login({ region: s.region, instanceId: s.instanceId, syncRoleArn: s.syncRoleArn, externalId: s.externalId, publicKey: (await newKeys(dir)).loginPublicKey, runner, fetchImpl });
      else await keys(dir, s);
      conn = connection({ dir, address: s.address, hostPublicKey: s.hostPublicKey, authorize });
      await conn.prepare();
      try { await conn.waitReady({ tries: 6 }); } catch (error) { fail(error?.code === 'selfhost_install_timeout' ? 'selfhost_unreachable' : error?.code || 'selfhost_unreachable'); }
      const free = await conn.freeBytes();
      note(`your server at ${s.address} has ${Math.round(free / 1e8) / 10} GB free`);
      if (free < dbBytes * 2.2 + 2e9) fail('selfhost_disk_short');
      await conn.openTunnel();
    },
    copyFunctions: args => copyFunctionsToServer({ ...args, conn, note }),
    async finish() { await conn?.close({ keepLogin: true }).catch(() => {}); await rm(dir, { recursive: true, force: true }).catch(() => {}); },
  };
}

/** Every Edge Function: downloaded from the source, installed on the server, then compared file by file by SHA-256. */
export async function copyFunctionsToServer({ source, workDir, cli = 'supabase', fetchImpl = globalThis.fetch, onProgress = null, preload = null, conn, note = () => {}, deps: { list = listFunctions, run = runCli, tar = tarOf } = {} }) {
  const fns = await list({ token: source.token, ref: source.ref, fetchImpl });
  const report = (stage, done) => { try { onProgress?.({ stage, done, total: fns.length }); } catch { /* best effort */ } };
  // The self-hosted server has its own built-in functions with these names.
  if (fns.some(f => ['main', 'hello'].includes(f.slug))) fail('selfhost_function_name_reserved');
  const trees = new Map();
  let matched = 0;
  try {
    let done = 0;
    for (const fn of fns) {
      const dir = join(workDir, fn.slug);
      await mkdir(dir, { recursive: true });
      if (preload) await preload(fn.slug, dir);
      else await run({ cli, cwd: dir, token: source.token, what: 'functions_download', args: ['functions', 'download', fn.slug, '--project-ref', source.ref, '--use-api'] });
      const root = join(dir, 'supabase', 'functions'), tree = await hashTree(root);
      if (!tree.length || !(await readdir(root)).includes(fn.slug)) fail('functions_download_empty');
      trees.set(fn.slug, tree);
      report('download', ++done);
      await conn.putFunctions(tar(root));
      report('deploy', done);
    }
    const there = new Map(fns.length ? await conn.functionHashes() : []);
    for (const fn of fns) if (trees.get(fn.slug).every(([path, sum]) => there.get(path) === sum)) matched++;
    report('verify', matched);
    const grand = lookup => computeFunctionsGrandHash(fns.map(fn => ({ slug: fn.slug, verifyJwt: fn.verifyJwt === true, files: trees.get(fn.slug).map(([p, h]) => [p, lookup ? there.get(p) || '' : h]) })));
    const a = grand(false), b = grand(true);
    const open = fns.filter(f => !f.verifyJwt).length;
    if (open) note(`${open} of ${fns.length} Edge Functions accept calls without a sign-in at Supabase.com. A self-hosted server has one switch for all of them and it is set to the safe side: FUNCTIONS_VERIFY_JWT=true in /opt/supabase-project/.env.`);
    return { source: fns.length, deployed: fns.length, matched, settingsMatched: fns.length - open, extraOnTarget: 0,
      grandHash: { source: a.grandHash, target: b.grandHash, equal: a.grandHash === b.grandHash, count: a.count, fileCount: a.fileCount, allEntrypointsValid: a.allEntrypointsValid } };
  } finally { await rm(workDir, { recursive: true, force: true }).catch(() => {}); }
}

function tarOf(dir) {
  const child = spawn('tar', ['-C', dir, '-cf', '-', '.'], { stdio: ['ignore', 'pipe', 'ignore'] });
  child.once('error', error => child.stdout.destroy(error));
  child.once('close', code => { if (code !== 0) child.stdout.destroy(new Error('tar')); });
  return child.stdout;
}
