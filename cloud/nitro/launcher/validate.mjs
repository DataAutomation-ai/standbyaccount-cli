/**
 * Nitro launcher configuration + launch-body validation.
 * Mirrors cloud/launcher/validate.mjs discipline: every value is checked,
 * errors name the variable or field only (never a value), and an empty
 * PCR0 allowlist means every launch is refused.
 */

const fail = (code, status = 400) => Object.assign(new Error(code), { code, status });
const configError = name => { throw Object.assign(new Error(`invalid_config: ${name}`), { code: 'invalid_config' }); };

export const JOB_ID_RE = /^[a-z0-9-]{1,40}$/;
export const REGION_RE = /^[a-z]{2}-[a-z]+-\d$/;
export const PCR0_RE = /^[a-f0-9]{96}$/;
const INSTANCE_TYPE_RE = /^[a-z][a-z0-9]*\.[a-z0-9]+$/;
const BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const AWS_KMS_ARN_RE = /^arn:aws:kms:[a-z]{2}-[a-z]+-\d:\d{12}:(?:key\/[a-f0-9-]{36}|alias\/[A-Za-z0-9/_-]{1,128})$/;
const SCHEDULE_OBJECT_RE = /^schedules\/[0-9a-f]{32}\/sc-[a-z0-9]{8,40}\/cp-[a-z0-9]{8,40}\.bundle$/;

const csv = value => String(value || '').split(',').map(part => part.trim()).filter(Boolean);
const jsonMap = (value, name) => {
  if (!value) return {};
  let parsed;
  try { parsed = JSON.parse(value); } catch { configError(name); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) configError(name);
  for (const [key, entry] of Object.entries(parsed)) if (!REGION_RE.test(key) || typeof entry !== 'string' || !entry) configError(name);
  return parsed;
};

export function configFromEnv(env = process.env) {
  // Owner exception scope (portfolio AGENTS.md, 2026-12-17): this fleet is
  // the one workload allowed in the management account. Refuse to start
  // pointed anywhere else, so a stray deploy cannot widen that exception.
  const accountId = String(env.PB_NITRO_ACCOUNT_ID || '');
  if (accountId !== '899867382621') configError('PB_NITRO_ACCOUNT_ID');
  const parentAmiByRegion = jsonMap(env.PB_NITRO_PARENT_AMI_BY_REGION, 'PB_NITRO_PARENT_AMI_BY_REGION');
  const subnetByRegion = jsonMap(env.PB_NITRO_SUBNET_BY_REGION, 'PB_NITRO_SUBNET_BY_REGION');
  const securityGroupByRegion = jsonMap(env.PB_NITRO_SG_BY_REGION, 'PB_NITRO_SG_BY_REGION');
  const kmsKeyByRegion = jsonMap(env.PB_NITRO_KMS_KEY_BY_REGION, 'PB_NITRO_KMS_KEY_BY_REGION');
  const eifBucketByRegion = jsonMap(env.PB_NITRO_EIF_BUCKET_BY_REGION, 'PB_NITRO_EIF_BUCKET_BY_REGION');
  const regions = Object.keys(parentAmiByRegion);
  if (!regions.length) configError('PB_NITRO_PARENT_AMI_BY_REGION');
  for (const region of regions) {
    if (!subnetByRegion[region] || !securityGroupByRegion[region] || !kmsKeyByRegion[region] || !eifBucketByRegion[region]) configError('PB_NITRO_REGION_MAPS');
  }
  const allowedPcr0s = csv(env.PB_NITRO_ALLOWED_PCR0).map(value => value.toLowerCase());
  if (!allowedPcr0s.every(value => PCR0_RE.test(value))) configError('PB_NITRO_ALLOWED_PCR0');
  const instanceProfile = String(env.PB_NITRO_INSTANCE_PROFILE || '');
  if (!/^[A-Za-z0-9+=,.@_-]{1,128}$/.test(instanceProfile)) configError('PB_NITRO_INSTANCE_PROFILE');
  const agentBundle = String(env.PB_NITRO_AGENT_BUNDLE_KEY || 'agent/pb-nitro-parent.tgz');
  const agentBundleSha256 = String(env.PB_NITRO_AGENT_BUNDLE_SHA256 || '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(agentBundleSha256)) configError('PB_NITRO_AGENT_BUNDLE_SHA256');
  const allowedInstanceTypes = csv(env.PB_NITRO_ALLOWED_INSTANCE_TYPES || 'm6a.xlarge,m6i.xlarge,m6a.2xlarge,m6i.2xlarge,r6i.2xlarge');
  if (!allowedInstanceTypes.length || !allowedInstanceTypes.every(type => INSTANCE_TYPE_RE.test(type))) configError('PB_NITRO_ALLOWED_INSTANCE_TYPES');
  const maxRunSecondsMax = Number(env.PB_NITRO_MAX_RUN_SECONDS_MAX || 5400);
  if (!Number.isSafeInteger(maxRunSecondsMax) || maxRunSecondsMax < 600 || maxRunSecondsMax > 86400) configError('PB_NITRO_MAX_RUN_SECONDS_MAX');
  const scheduleBucket = String(env.PB_NITRO_SCHEDULE_BUCKET || '').trim();
  if (scheduleBucket && !BUCKET_RE.test(scheduleBucket)) configError('PB_NITRO_SCHEDULE_BUCKET');
  const scheduleRegion = String(env.PB_NITRO_SCHEDULE_REGION || 'us-east-1').trim();
  if (!REGION_RE.test(scheduleRegion)) configError('PB_NITRO_SCHEDULE_REGION');
  const vaultBucketByRegion = env.PB_NITRO_VAULT_BUCKET_BY_REGION
    ? jsonMap(env.PB_NITRO_VAULT_BUCKET_BY_REGION, 'PB_NITRO_VAULT_BUCKET_BY_REGION')
    : Object.fromEntries(regions.map(region => [region, `pb-nitro-vaults-${accountId}-${region}`]));
  return Object.freeze({
    accountId, parentAmiByRegion, subnetByRegion, securityGroupByRegion, kmsKeyByRegion, eifBucketByRegion,
    vaultBucketByRegion: Object.freeze(vaultBucketByRegion),
    regions: Object.freeze(regions), allowedPcr0s: Object.freeze(allowedPcr0s), instanceProfile,
    agentBundle, agentBundleSha256, allowedInstanceTypes: Object.freeze(allowedInstanceTypes), maxRunSecondsMax,
    scheduleBucket, scheduleRegion,
  });
}

export function validateLaunch(body, config) {
  if (!body || typeof body !== 'object') throw fail('invalid_body');
  const jobId = String(body.jobId || '');
  if (!JOB_ID_RE.test(jobId)) throw fail('invalid_job_id');
  // Control plane historically calls the placement field `zone`; on the
  // Nitro provider it carries the AWS region (see copy-flow PB_COPY_PROVIDER).
  const region = String(body.region || body.zone || '');
  if (!config.regions.includes(region)) throw fail('region_not_enabled', 400);
  const pcr0 = String(body.pcr0 || body.imageDigest || '').toLowerCase();
  if (!PCR0_RE.test(pcr0) || !config.allowedPcr0s.includes(pcr0)) throw fail('image_not_allowed', 400);
  const instanceType = String(body.instanceType || body.machine || config.allowedInstanceTypes[0]);
  if (!config.allowedInstanceTypes.includes(instanceType)) throw fail('machine_not_allowed', 400);
  const maxRunSeconds = Number(body.maxRunSeconds);
  if (!Number.isSafeInteger(maxRunSeconds) || maxRunSeconds < 600 || maxRunSeconds > config.maxRunSecondsMax) throw fail('invalid_max_run_seconds');
  const secretPayload = body.secretPayload;
  if (typeof secretPayload !== 'string' || !secretPayload || secretPayload.length > 96 * 1024) throw fail('invalid_secret_payload');
  let parsed;
  try { parsed = JSON.parse(secretPayload); } catch { throw fail('invalid_secret_payload'); }
  // Allow AWS KMS + S3 schedule bundles and selection stores; refuse legacy
  // Google KMS/GCS bundles or unsupported manifests definitely up front.
  const options = parsed?.options || {};
  if (options.manifest) throw fail('nitro_bundles_not_yet', 400);
  if (options.schedule && !AWS_KMS_ARN_RE.test(options.schedule.kmsKey || '')) throw fail('nitro_bundles_not_yet', 400);
  if (options.selectionStore && !AWS_KMS_ARN_RE.test(options.selectionStore.kmsKey || '')) throw fail('nitro_bundles_not_yet', 400);
  if (parsed?.mode === 'scheduled') throw fail('nitro_bundles_not_yet', 400);
  // Size the enclave to fit the chosen parent EC2 instance:
  // 4-vCPU / 16 GiB .xlarge hosts allocate 2 vCPU + 12 GiB to the enclave (leaving 2 vCPU + 4 GiB for the parent);
  // 8-vCPU / 32+ GiB .2xlarge hosts allocate 4 vCPU + 24 GiB by default.
  const isXlarge = /\.xlarge$/.test(instanceType);
  const defaultCpu = isXlarge ? 2 : 4;
  const maxCpu = isXlarge ? 2 : 8;
  const defaultMemoryMiB = isXlarge ? 12288 : 24576;
  const maxMemoryMiB = isXlarge ? 12288 : 114688;
  const cpuCount = Number(body.enclaveCpuCount || defaultCpu);
  const memoryMiB = Number(body.enclaveMemoryMiB || defaultMemoryMiB);
  if (![2, 4, 6, 8].includes(cpuCount) || cpuCount > maxCpu) throw fail('invalid_enclave_cpu');
  if (!Number.isSafeInteger(memoryMiB) || memoryMiB < 4096 || memoryMiB > maxMemoryMiB) throw fail('invalid_enclave_memory');
  return Object.freeze({ jobId, region, pcr0, instanceType, maxRunSeconds, secretPayload, parsedSecret: parsed, cpuCount, memoryMiB });
}

export function validateJobRef(body, config) {
  const jobId = String(body?.jobId || '');
  if (!JOB_ID_RE.test(jobId)) throw fail('invalid_job_id');
  const region = String(body?.region || body?.zone || '');
  if (region && !config.regions.includes(region)) throw fail('region_not_enabled', 400);
  return { jobId, region: region || null };
}

export function validateDeleteBundle(body, config) {
  if (!config.scheduleBucket) throw fail('schedule_store_unconfigured', 503);
  const bucket = String(body?.bucket || '');
  const object = String(body?.object || '');
  if (bucket !== config.scheduleBucket || !SCHEDULE_OBJECT_RE.test(object)) throw fail('invalid_bundle_ref', 400);
  return { bucket, object };
}
