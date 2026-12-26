/**
 * Nitro launcher core: the same /launch /delete /status /janitor /result
 * contract as pb-launcher (cloud/launcher), backed by EC2 parents running
 * one Nitro Enclave each. AWS clients are injected per region so the whole
 * core is unit-testable without AWS. A fresh parent per job; the job secret
 * reaches the parent only as a KMS envelope (lib/job-envelope.mjs).
 */
import { RunInstancesCommand, TerminateInstancesCommand, DescribeInstancesCommand } from '@aws-sdk/client-ec2';
import { sealJobEnvelope } from '../lib/job-envelope.mjs';
import { hostsFromUrls } from '../lib/allowlist.mjs';
import { readJobCloudWatchLogs } from '../lib/cloudwatch-sink.mjs';
import {
  ACCOUNT_HASH_RE,
  MANAGED_VAULT_MAX_BYTES,
  assertAccountVaultKey,
  deleteManagedVaultCapsule,
  enforceManagedVaultQuota,
  listManagedVaultCapsules,
  presignManagedVaultGetUrl,
} from '../lib/managed-vault.mjs';
import { deleteNitroBundleObject, kmsRegionFromArn } from '../lib/schedule-store.mjs';
import { nitroBindingNonce, parseAttestationDocument, parseNitroUserData, verifyNitroAttestation } from '../../../src/lib/nitro-attestation.js';
import { validateDeleteBundle, validateJobRef, validateLaunch } from './validate.mjs';
import { buildParentConfig, buildUserData } from './boot.mjs';

const fail = (code, status = 400) => Object.assign(new Error(code), { code, status });
export const nitroName = jobId => `pb-nitro-${jobId}`;

const jobTagFilters = jobId => [
  { Name: 'tag:pb:job', Values: [jobId] },
  { Name: 'instance-state-name', Values: ['pending', 'running', 'stopping', 'stopped'] },
];

async function findJobInstances(ec2, jobId) {
  const out = await ec2.send(new DescribeInstancesCommand({ Filters: jobTagFilters(jobId) }));
  return (out?.Reservations || []).flatMap(reservation => reservation.Instances || []);
}

export function createLauncher({ config, ec2ForRegion, kmsForRegion, s3ForRegion = null, cwForRegion = null, getCredentials = null, log = () => {}, now = () => Date.now() } = {}) {
  if (!config || typeof ec2ForRegion !== 'function' || typeof kmsForRegion !== 'function') throw fail('launcher_misconfigured', 500);

  async function launch(body) {
    const plan = validateLaunch(body, config);
    const kms = kmsForRegion(plan.region);
    const envelope = await sealJobEnvelope({ kms, keyId: config.kmsKeyByRegion[plan.region], jobId: plan.jobId, secretText: plan.secretPayload });
    const secret = plan.parsedSecret;
    const bundleHosts = [];
    for (const store of [secret?.options?.schedule, secret?.options?.selectionStore]) {
      if (!store) continue;
      const storeRegion = kmsRegionFromArn(store.kmsKey) || config.scheduleRegion || 'us-east-1';
      bundleHosts.push(`kms.${storeRegion}.amazonaws.com`, `s3.${storeRegion}.amazonaws.com`);
      if (store.bucket) bundleHosts.push(`${store.bucket}.s3.${storeRegion}.amazonaws.com`);
    }
    if (secret?.options?.managedVault?.bucket) {
      const vr = secret.options.managedVault.region || plan.region;
      bundleHosts.push(`s3.${vr}.amazonaws.com`, `${secret.options.managedVault.bucket}.s3.${vr}.amazonaws.com`);
    }
    const allowlistHosts = [...new Set([...hostsFromUrls([secret?.callbackUrl, secret?.options?.handoff?.relayUrl]), ...bundleHosts])];
    const parentConfig = buildParentConfig({ config, plan, envelope, allowlistHosts, expiresAtEpochSeconds: Math.floor(now() / 1000) + plan.maxRunSeconds + 1800 });
    const ec2 = ec2ForRegion(plan.region);
    const command = new RunInstancesCommand({
      ImageId: config.parentAmiByRegion[plan.region],
      InstanceType: plan.instanceType,
      MinCount: 1,
      MaxCount: 1,
      EnclaveOptions: { Enabled: true },
      InstanceInitiatedShutdownBehavior: 'terminate',
      DisableApiTermination: false,
      IamInstanceProfile: { Name: config.instanceProfile },
      MetadataOptions: { HttpTokens: 'required', HttpEndpoint: 'enabled', HttpPutResponseHopLimit: 1 },
      NetworkInterfaces: [{
        DeviceIndex: 0, AssociatePublicIpAddress: true,
        SubnetId: config.subnetByRegion[plan.region], Groups: [config.securityGroupByRegion[plan.region]],
      }],
      BlockDeviceMappings: [{ DeviceName: '/dev/xvda', Ebs: { VolumeType: 'gp3', VolumeSize: 30, Encrypted: true, DeleteOnTermination: true } }],
      UserData: Buffer.from(buildUserData({ config, plan, parentConfig }), 'utf8').toString('base64'),
      TagSpecifications: [{
        ResourceType: 'instance',
        Tags: [
          { Key: 'Name', Value: nitroName(plan.jobId) },
          { Key: 'pb:job', Value: plan.jobId },
          { Key: 'pb:nitro', Value: 'true' },
          { Key: 'pb:expires', Value: String(parentConfig.expiresAtEpochSeconds) },
        ],
      }],
    });
    let launched;
    try { launched = await ec2.send(command); } catch { throw fail('ec2_launch_failed', 502); }
    const instance = launched?.Instances?.[0];
    if (!instance?.InstanceId) throw fail('ec2_launch_failed', 502);
    log({ event: 'launched', jobId: plan.jobId, region: plan.region, instanceId: instance.InstanceId });
    return { jobId: plan.jobId, instanceId: instance.InstanceId, region: plan.region, zone: plan.region, pcr0: plan.pcr0, machine: plan.instanceType };
  }

  async function terminateIn(region, instances) {
    const ids = instances.map(instance => instance.InstanceId).filter(Boolean);
    if (!ids.length) return 0;
    await ec2ForRegion(region).send(new TerminateInstancesCommand({ InstanceIds: ids }));
    return ids.length;
  }

  async function remove(body) {
    const { jobId, region } = validateJobRef(body, config);
    const regions = region ? [region] : config.regions;
    let terminated = 0;
    for (const candidate of regions) terminated += await terminateIn(candidate, await findJobInstances(ec2ForRegion(candidate), jobId));
    return { jobId, terminated };
  }

  async function status(body) {
    const { jobId, region } = validateJobRef(body, config);
    const regions = region ? [region] : config.regions;
    for (const candidate of regions) {
      const instances = await findJobInstances(ec2ForRegion(candidate), jobId);
      if (instances.length) return { jobId, exists: true, state: instances[0]?.State?.Name || 'unknown', zone: candidate, region: candidate };
    }
    return { jobId, exists: false, state: 'absent' };
  }

  async function janitor() {
    let terminated = 0;
    const nowSeconds = Math.floor(now() / 1000);
    for (const region of config.regions) {
      const ec2 = ec2ForRegion(region);
      const out = await ec2.send(new DescribeInstancesCommand({
        Filters: [
          { Name: 'tag:pb:nitro', Values: ['true'] },
          { Name: 'instance-state-name', Values: ['pending', 'running', 'stopping', 'stopped'] },
        ],
      }));
      const expired = (out?.Reservations || []).flatMap(r => r.Instances || []).filter(instance => {
        const expires = Number((instance.Tags || []).find(tag => tag.Key === 'pb:expires')?.Value || 0);
        return expires > 0 && expires < nowSeconds;
      });
      terminated += await terminateIn(region, expired);
    }
    return { terminated };
  }

  /**
   * Smoke proof from the enclave (job token checked by the server wrapper):
   * the attestation document must be fresh, PCR0-allowlisted, and its signed
   * user_data must name this job and the smoke hash -- the Nitro analogue of
   * the Google smoke token claims in cloud/launcher.
   */
  async function result(body) {
    if (body?.event !== 'smoke' || typeof body?.jobId !== 'string' || typeof body?.sha256 !== 'string' || typeof body?.attestationToken !== 'string') throw fail('invalid_result');
    if (!body.attestationToken.startsWith('nitro1.')) throw fail('bad_attestation_document');
    const documentBytes = Buffer.from(body.attestationToken.slice('nitro1.'.length), 'base64url');
    const preview = parseAttestationDocument(documentBytes);
    const signed = parseNitroUserData(preview.userData);
    const expectedNonces = [`pb-job:${body.jobId}`, `pb-sha:${body.sha256}`];
    if (signed.nonces.length !== expectedNonces.length || signed.nonces.some((nonce, index) => nonce !== expectedNonces[index])) throw fail('attestation_nonce_mismatch');
    if (!config.allowedPcr0s.includes(preview.pcrs[0])) throw fail('image_not_allowed', 400);
    await verifyNitroAttestation(documentBytes, {
      expectedPcrs: { 0: preview.pcrs[0] },
      nonce: await nitroBindingNonce(signed.nonces),
      now: now(),
    });
    log({ event: 'smoke_verified', jobId: body.jobId });
    return { ok: true };
  }

  async function deleteBundle(body) {
    const { bucket, object } = validateDeleteBundle(body, config);
    if (typeof s3ForRegion !== 'function') throw fail('schedule_store_unconfigured', 503);
    await deleteNitroBundleObject({ s3: s3ForRegion(config.scheduleRegion || 'us-east-1'), bucket, object });
    return { ok: true, bucket, object };
  }

  async function logs(body) {
    const { jobId, region } = validateJobRef(body, config);
    const regions = region ? [region] : config.regions;
    if (typeof cwForRegion !== 'function') {
      return { status: 'not_configured', provider: 'aws_nitro', vmName: nitroName(jobId), region: regions[0] || null, rows: [], workloadLogCount: 0, humanAccessCount: 0, vmCreatedAt: null, vmDeletedAt: null };
    }
    let last = null;
    for (const candidate of regions) {
      const res = await readJobCloudWatchLogs({ cwClient: cwForRegion(candidate), jobId, region: candidate });
      if (res.status === 'verified' && res.rows.length > 0) return res;
      last = res;
    }
    return last || { status: 'pending', provider: 'aws_nitro', vmName: nitroName(jobId), region: regions[0] || null, rows: [], workloadLogCount: 0, humanAccessCount: 0, vmCreatedAt: null, vmDeletedAt: null };
  }

  async function vaultList(body) {
    if (typeof s3ForRegion !== 'function') throw fail('vault_store_unconfigured', 503);
    const accountHash = String(body?.accountHash || '');
    if (!ACCOUNT_HASH_RE.test(accountHash)) throw fail('invalid_account_hash', 400);
    return listManagedVaultCapsules({ s3ForRegion, vaultBucketByRegion: config.vaultBucketByRegion, accountHash, nowMs: now() });
  }

  async function vaultPresign(body) {
    const accountHash = String(body?.accountHash || '');
    const region = String(body?.region || '');
    const key = String(body?.key || '');
    if (!config.regions.includes(region) || !config.vaultBucketByRegion?.[region]) throw fail('region_not_enabled', 400);
    const { filename } = assertAccountVaultKey(accountHash, key);
    const credentials = typeof getCredentials === 'function' ? await getCredentials(region) : null;
    if (!credentials?.accessKeyId) throw fail('presign_credentials_unavailable', 503);
    return presignManagedVaultGetUrl({
      region,
      bucket: config.vaultBucketByRegion[region],
      key,
      credentials,
      filename,
      expiresSeconds: 300,
      now: new Date(now()),
    });
  }

  async function vaultDelete(body) {
    if (typeof s3ForRegion !== 'function') throw fail('vault_store_unconfigured', 503);
    const accountHash = String(body?.accountHash || '');
    const region = String(body?.region || '');
    const key = String(body?.key || '');
    if (!config.regions.includes(region) || !config.vaultBucketByRegion?.[region]) throw fail('region_not_enabled', 400);
    return deleteManagedVaultCapsule({ s3: s3ForRegion(region), bucket: config.vaultBucketByRegion[region], accountHash, key });
  }

  async function vaultEnforce(body) {
    if (typeof s3ForRegion !== 'function') throw fail('vault_store_unconfigured', 503);
    const accountHash = String(body?.accountHash || '');
    if (!ACCOUNT_HASH_RE.test(accountHash)) throw fail('invalid_account_hash', 400);
    const maxBytes = Number.isSafeInteger(body?.maxBytes) && body.maxBytes > 0 ? Math.min(body.maxBytes, MANAGED_VAULT_MAX_BYTES) : MANAGED_VAULT_MAX_BYTES;
    return enforceManagedVaultQuota({ s3ForRegion, vaultBucketByRegion: config.vaultBucketByRegion, accountHash, maxBytes, nowMs: now() });
  }

  return Object.freeze({ launch, delete: remove, status, janitor, result, deleteBundle, logs, vaultList, vaultPresign, vaultDelete, vaultEnforce });
}
