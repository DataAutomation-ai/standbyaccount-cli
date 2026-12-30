/**
 * Create ONE server and its firewall in the customer's own cloud account: AWS, Hetzner or DigitalOcean. Runs only inside the runner, with the
 * credential the customer sealed to it. Everything made here is named standby-<ref>, and `remove` deletes only the IDs this run created.
 * Error codes are fixed words; provider answers can quote account details, so they are never kept.
 */
import { createHash, createHmac } from 'node:crypto';
import { selfHostServerName } from '../../../src/lib/self-host.js';

/** The one restricted account the runner uses on the server (setup.mjs). */
const LOGIN_USER = 'standby';

const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };
const MIN = Object.freeze({ cores: 2, memoryGb: 8, diskGb: 80 });
const TAG = 'standbyaccount';
const PUBLIC_V4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

/** Disk for the data, its indexes and Supabase itself: three times the data plus 40 GB, at least 80. */
export const diskNeededGb = dataBytes => Math.max(MIN.diskGb, Math.ceil((Math.max(0, dataBytes) / 1e9) * 3 + 40));

function refused(status) {
  if (status === 401 || status === 403) fail('selfhost_cloud_key_refused', { http: status });
  if (status === 402 || status === 412) fail('selfhost_cloud_account_limit', { http: status });
  if (status === 429) fail('selfhost_cloud_busy', { http: status });
  fail('selfhost_cloud_refused', { http: status });
}

function jsonApi(base, token, fetchImpl) {
  return async (method, path, body, { accept = [] } = {}) => {
    let res;
    try {
      res = await fetchImpl(`${base}${path}`, { method, redirect: 'error', signal: AbortSignal.timeout(30_000),
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    } catch { fail('selfhost_cloud_unreachable'); }
    if (!res.ok && !accept.includes(res.status)) refused(res.status);
    if (!res.ok || res.status === 204) return null;
    return res.json().catch(() => fail('selfhost_cloud_refused'));
  };
}

const cheapest = (list, limit) => {
  const best = list.sort((a, b) => a.monthly - b.monthly)[0];
  if (!best) fail('selfhost_no_server_size');
  if (!(best.monthly <= limit)) fail('selfhost_price_over_limit', { monthly: Math.ceil(best.monthly) });
  return best;
};

function hetzner({ token, region, maxMonthlyUsd }, fetchImpl) {
  const api = jsonApi('https://api.hetzner.cloud/v1', token, fetchImpl);
  return {
    async pick(diskGb) {
      const all = [];
      for (let page = 1; page <= 10; page++) {
        const got = await api('GET', `/server_types?per_page=50&page=${page}`);
        all.push(...(got?.server_types || []));
        if (!got?.meta?.pagination?.next_page) break;
      }
      // Hetzner bills in euro. A quarter is added so the customer's dollar limit is never passed by the exchange rate; tax comes on top.
      return cheapest(all.filter(t => t.architecture === 'x86' && t.cores >= MIN.cores && t.memory >= MIN.memoryGb && t.disk >= diskGb
        && !(t.locations || []).some(l => l.name === region && l.deprecation) && !t.deprecation)
        .map(t => ({ size: t.name, monthly: Number(t.prices?.find(p => p.location === region)?.price_monthly?.net) * 1.25 })).filter(t => t.monthly > 0), maxMonthlyUsd);
    },
    async exists(name) { return ((await api('GET', `/servers?name=${name}`))?.servers || []).length > 0; },
    async create({ name, size, userData, made }) {
      const fw = await api('POST', '/firewalls', { name, labels: { [TAG]: 'true' }, rules: [{ direction: 'in', protocol: 'tcp', port: '22', source_ips: ['0.0.0.0/0', '::/0'] }] });
      made.firewall = fw?.firewall?.id ?? fail('selfhost_cloud_refused');
      const got = await api('POST', '/servers', { name, server_type: size, image: 'ubuntu-24.04', location: region, user_data: userData, labels: { [TAG]: 'true' }, firewalls: [{ firewall: made.firewall }] });
      made.server = got?.server?.id ?? fail('selfhost_cloud_refused');
    },
    async address(made) { return (await api('GET', `/servers/${made.server}`))?.server?.public_net?.ipv4?.ip || null; },
    async removeServer(made) { await api('DELETE', `/servers/${made.server}`, null, { accept: [404] }); },
    async removeFirewall(made) { await api('DELETE', `/firewalls/${made.firewall}`, null, { accept: [404] }); },
  };
}

function digitalocean({ token, region, maxMonthlyUsd }, fetchImpl) {
  const api = jsonApi('https://api.digitalocean.com/v2', token, fetchImpl);
  const anywhere = { addresses: ['0.0.0.0/0', '::/0'] };
  return {
    async pick(diskGb) {
      const sizes = (await api('GET', '/sizes?per_page=200'))?.sizes || [];
      return cheapest(sizes.filter(s => s.available === true && s.regions?.includes(region) && s.vcpus >= MIN.cores && s.memory >= MIN.memoryGb * 1024 && s.disk >= diskGb && !/^gpu/.test(s.slug))
        .map(s => ({ size: s.slug, monthly: Number(s.price_monthly) })).filter(s => s.monthly > 0), maxMonthlyUsd);
    },
    async exists(name) { return ((await api('GET', `/droplets?tag_name=${name}`))?.droplets || []).length > 0; },
    async create({ name, size, userData, made }) {
      // The firewall is bound to the tag before the server exists, so the server is never open.
      await api('POST', '/tags', { name });
      const fw = await api('POST', '/firewalls', { name, tags: [name], inbound_rules: [{ protocol: 'tcp', ports: '22', sources: anywhere }],
        outbound_rules: [{ protocol: 'tcp', ports: 'all', destinations: anywhere }, { protocol: 'udp', ports: 'all', destinations: anywhere }, { protocol: 'icmp', destinations: anywhere }] });
      made.firewall = fw?.firewall?.id ?? fail('selfhost_cloud_refused');
      const got = await api('POST', '/droplets', { name, region, size, image: 'ubuntu-24-04-x64', user_data: userData, tags: [name] });
      made.server = got?.droplet?.id ?? fail('selfhost_cloud_refused');
    },
    async address(made) { return ((await api('GET', `/droplets/${made.server}`))?.droplet?.networks?.v4 || []).find(n => n.type === 'public')?.ip_address || null; },
    async removeServer(made) { await api('DELETE', `/droplets/${made.server}`, null, { accept: [404] }); },
    async removeFirewall(made) { await api('DELETE', `/firewalls/${made.firewall}`, null, { accept: [404] }); },
  };
}

const sha = v => createHash('sha256').update(v).digest('hex');
const hmac = (k, v) => createHmac('sha256', k).update(v).digest();
const enc = v => encodeURIComponent(v).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
/** A signed AWS request. With a session token the token is part of what is signed; `target` is the operation of a JSON service. */
function signedAws({ service, region, accessKeyId, secretAccessKey, sessionToken = null, body, type, target = null, now = new Date() }) {
  const host = `${service}.${region}.amazonaws.com`;
  const time = now.toISOString().replace(/[-:]|\.\d{3}/g, ''), day = time.slice(0, 8);
  const extra = [...(sessionToken ? [['x-amz-security-token', sessionToken]] : []), ...(target ? [['x-amz-target', target]] : [])];
  const signed = ['content-type', 'host', 'x-amz-date', ...extra.map(([k]) => k)].join(';');
  const canonical = `POST\n/\n\ncontent-type:${type}\nhost:${host}\nx-amz-date:${time}\n${extra.map(([k, v]) => `${k}:${v}\n`).join('')}\n${signed}\n${sha(body)}`;
  const scope = `${day}/${region}/${service}/aws4_request`;
  const key = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, day), region), service), 'aws4_request');
  const signature = createHmac('sha256', key).update(`AWS4-HMAC-SHA256\n${time}\n${scope}\n${sha(canonical)}`).digest('hex');
  return { url: `https://${host}/`, body, headers: { 'Content-Type': type, 'X-Amz-Date': time, ...(sessionToken ? { 'X-Amz-Security-Token': sessionToken } : {}), ...(target ? { 'X-Amz-Target': target } : {}),
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${signature}` } };
}
/** The "query" services (EC2, STS). */
export const awsQueryRequest = ({ version, params, ...rest }) => signedAws({ ...rest, type: 'application/x-www-form-urlencoded; charset=utf-8',
  body: Object.entries({ ...params, Version: version }).map(([k, v]) => `${enc(k)}=${enc(String(v))}`).join('&') });
export const ec2Request = args => awsQueryRequest({ service: 'ec2', version: '2016-11-15', ...args });

/**
 * AWS without an access key: the runner borrows the role the customer's template created, for one hour, with the one-time code the
 * customer's browser made. `base` is the runner's own identity; `stsRegion` is where the runner itself runs. Nothing AWS answers is kept
 * in an error.
 */
export async function assumeCustomerRole({ roleArn, externalId, base, stsRegion, fetchImpl = globalThis.fetch }) {
  if (!base?.accessKeyId || !base?.secretAccessKey || !/^[a-z]{2}-[a-z]{2,12}-\d$/.test(String(stsRegion || ''))) fail('selfhost_runner_identity_missing');
  const req = awsQueryRequest({ service: 'sts', version: '2011-06-15', region: stsRegion, accessKeyId: base.accessKeyId, secretAccessKey: base.secretAccessKey, sessionToken: base.sessionToken || null,
    params: { Action: 'AssumeRole', RoleArn: roleArn, ExternalId: externalId, RoleSessionName: 'standbyaccount-runner', DurationSeconds: 3600 } });
  let res, text;
  try { res = await fetchImpl(req.url, { method: 'POST', headers: req.headers, body: req.body, redirect: 'error', signal: AbortSignal.timeout(30_000) }); text = await res.text(); } catch { fail('selfhost_cloud_unreachable'); }
  // The role is missing, was deleted, or was made for another copy (wrong one-time code): AWS answers the same for all three, on purpose.
  if (res.status === 403) fail('selfhost_cloud_permission_refused', { http: 403 });
  if (!res.ok) fail(res.status === 429 || res.status >= 500 ? 'selfhost_cloud_busy' : 'selfhost_cloud_refused', { http: res.status });
  const one = tag => new RegExp(`<${tag}>([^<]+)</${tag}>`).exec(text || '')?.[1] || null;
  const got = { accessKeyId: one('AccessKeyId'), secretAccessKey: one('SecretAccessKey'), sessionToken: one('SessionToken') };
  if (!got.accessKeyId || !got.secretAccessKey || !got.sessionToken) fail('selfhost_cloud_refused');
  return got;
}

/** Borrowed credentials last an hour; a long sync borrows again ten minutes before that. */
const BORROW_MS = 50 * 60_000;
/** AWS honours a pushed login key for 60 seconds; a new one goes up before that when the runner logs in again. */
const LOGIN_KEY_MS = 40_000;

/**
 * Ongoing sync, AWS: before each login the runner borrows the customer's SYNC role and hands the server the public half of a key made for
 * this run. AWS serves it to the server for 60 seconds. Nothing that can log in is ever stored: delete the role and the syncs stop.
 */
export function createSyncLogin({ region, instanceId, syncRoleArn, externalId, publicKey, runner, fetchImpl = globalThis.fetch, now = Date.now }) {
  let borrowed = null, borrowedAt = 0, sentAt = -Infinity;
  return async () => {
    if (now() - sentAt < LOGIN_KEY_MS) return;
    if (!borrowed || now() - borrowedAt > BORROW_MS) {
      borrowed = await assumeCustomerRole({ roleArn: syncRoleArn, externalId, base: runner?.credentials, stsRegion: runner?.region, fetchImpl });
      borrowedAt = now();
    }
    const req = signedAws({ service: 'ec2-instance-connect', region, ...borrowed, now: new Date(now()), type: 'application/x-amz-json-1.1', target: 'AWSEC2InstanceConnectService.SendSSHPublicKey',
      body: JSON.stringify({ InstanceId: instanceId, InstanceOSUser: LOGIN_USER, SSHPublicKey: publicKey }) });
    let res, text;
    try { res = await fetchImpl(req.url, { method: 'POST', headers: req.headers, body: req.body, redirect: 'error', signal: AbortSignal.timeout(30_000) }); text = await res.text(); } catch { fail('selfhost_cloud_unreachable'); }
    if (!res.ok) {
      const kind = /"__type"\s*:\s*"(?:[^"#]*#)?([A-Za-z0-9]{1,60})"/.exec(text || '')?.[1] || '';
      if (/^EC2Instance(NotFound|Unavailable|StateInvalid)/.test(kind)) fail('selfhost_server_stopped', { http: res.status });
      if (res.status === 403 || /^(AuthException|AccessDenied)/.test(kind)) fail('selfhost_cloud_permission_refused', { http: res.status });
      fail(res.status === 429 || res.status >= 500 || kind === 'ThrottlingException' ? 'selfhost_cloud_busy' : 'selfhost_cloud_refused', { http: res.status });
    }
    sentAt = now();
  };
}

/**
 * AWS: one fixed size, m7i-flex.large (2 processors, 8 GB). The price is an ESTIMATE from US list prices ($0.09576 an hour, $0.08 per GB of
 * disk, $3.65 for the address); other regions are counted a third higher.
 */
const AWS_SIZE = 'm7i-flex.large';
/** The customer's permission (public/self-host/aws-runner-role.yaml) only reaches things labelled with this server's own ID. */
const taggedFor = ref => (type, n = 1, name = null) => ({ [`TagSpecification.${n}.ResourceType`]: type, [`TagSpecification.${n}.Tag.1.Key`]: TAG, [`TagSpecification.${n}.Tag.1.Value`]: ref,
  ...(name ? { [`TagSpecification.${n}.Tag.2.Key`]: 'Name', [`TagSpecification.${n}.Tag.2.Value`]: name } : {}) });
export const awsMonthlyEstimate = (region, diskGb) => (0.09576 * 730 + 0.08 * diskGb + 3.65) * (region.startsWith('us-') ? 1 : 1.34);
function aws({ accessKeyId, secretAccessKey, roleArn, externalId, region, maxMonthlyUsd, ref }, fetchImpl, runner = null) {
  const tagged = taggedFor(ref);
  let borrowed = null;
  const credentials = () => (roleArn ? (borrowed ||= assumeCustomerRole({ roleArn, externalId, base: runner?.credentials, stsRegion: runner?.region, fetchImpl })) : { accessKeyId, secretAccessKey });
  const call = async (Action, params = {}, { accept = [] } = {}) => {
    const req = ec2Request({ region, ...(await credentials()), params: { Action, ...params } });
    let res, text;
    try { res = await fetchImpl(req.url, { method: 'POST', headers: req.headers, body: req.body, redirect: 'error', signal: AbortSignal.timeout(30_000) }); text = await res.text(); } catch { fail('selfhost_cloud_unreachable'); }
    if (res.ok) return text;
    const code = /<Code>([A-Za-z.]{1,80})<\/Code>/.exec(text)?.[1] || '';
    if (accept.includes(code)) return null;
    if (/^(AuthFailure|UnauthorizedOperation|InvalidClientTokenId|SignatureDoesNotMatch|OptInRequired)$/.test(code)) fail('selfhost_cloud_key_refused', { http: res.status });
    if (/LimitExceeded$|^PendingVerification$|^InvalidParameterCombination$/.test(code)) fail('selfhost_cloud_account_limit', { http: res.status });
    if (/^(InsufficientInstanceCapacity|RequestLimitExceeded|Unavailable|InternalError)$/.test(code)) fail('selfhost_cloud_busy', { http: res.status });
    fail('selfhost_cloud_refused', { http: res.status });
  };
  const one = (text, tag) => new RegExp(`<${tag}>([^<]+)</${tag}>`).exec(text || '')?.[1] || null;
  let disk = MIN.diskGb;
  return {
    async pick(diskGb) { disk = diskGb; return cheapest([{ size: AWS_SIZE, monthly: awsMonthlyEstimate(region, diskGb) }], maxMonthlyUsd); },
    async exists(name) {
      return /<instanceId>/.test(await call('DescribeInstances', { 'Filter.1.Name': 'tag:Name', 'Filter.1.Value.1': name,
        'Filter.2.Name': 'instance-state-name', 'Filter.2.Value.1': 'pending', 'Filter.2.Value.2': 'running', 'Filter.2.Value.3': 'stopping', 'Filter.2.Value.4': 'stopped' }));
    },
    async create({ name, size, userData, made }) {
      const vpc = one(await call('DescribeVpcs', { 'Filter.1.Name': 'is-default', 'Filter.1.Value.1': 'true' }), 'vpcId') || fail('selfhost_aws_no_network');
      // Canonical's own account; the newest image by its creation date.
      const images = await call('DescribeImages', { 'Owner.1': '099720109477', 'Filter.1.Name': 'name', 'Filter.1.Value.1': 'ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*', 'Filter.2.Name': 'state', 'Filter.2.Value.1': 'available' });
      const image = [...images.matchAll(/<imageId>(ami-[a-f0-9]+)<\/imageId>[\s\S]*?<creationDate>([^<]+)<\/creationDate>/g)].sort((a, b) => (a[2] < b[2] ? 1 : -1))[0]?.[1] || fail('selfhost_cloud_refused');
      made.firewall = one(await call('CreateSecurityGroup', { GroupName: name, GroupDescription: 'StandbyAccount runner login only', VpcId: vpc, ...tagged('security-group') }), 'groupId') || fail('selfhost_cloud_refused');
      await call('AuthorizeSecurityGroupIngress', { GroupId: made.firewall, 'IpPermissions.1.IpProtocol': 'tcp', 'IpPermissions.1.FromPort': 22, 'IpPermissions.1.ToPort': 22, 'IpPermissions.1.IpRanges.1.CidrIp': '0.0.0.0/0' });
      made.server = one(await call('RunInstances', { ImageId: image, InstanceType: size, MinCount: 1, MaxCount: 1, UserData: Buffer.from(userData).toString('base64'), ClientToken: name,
        'NetworkInterface.1.DeviceIndex': 0, 'NetworkInterface.1.AssociatePublicIpAddress': 'true', 'NetworkInterface.1.SecurityGroupId.1': made.firewall,
        'MetadataOptions.HttpTokens': 'required', 'MetadataOptions.HttpPutResponseHopLimit': 1,
        'BlockDeviceMapping.1.DeviceName': '/dev/sda1', 'BlockDeviceMapping.1.Ebs.VolumeSize': disk, 'BlockDeviceMapping.1.Ebs.VolumeType': 'gp3', 'BlockDeviceMapping.1.Ebs.Encrypted': 'true', 'BlockDeviceMapping.1.Ebs.DeleteOnTermination': 'true',
        ...tagged('instance', 1, name), ...tagged('network-interface', 2), ...tagged('volume', 3) }), 'instanceId') || fail('selfhost_cloud_refused');
    },
    // An ordinary AWS address changes when the server is stopped and started; a permanent one keeps the sync working and costs the same.
    async address(made) {
      const text = await call('DescribeInstances', { 'InstanceId.1': made.server }, { accept: ['InvalidInstanceID.NotFound'] });
      if (!/<instanceState>\s*<code>16<\/code>/.test(text || '')) return null;
      if (!made.addressId) {
        const got = await call('AllocateAddress', { Domain: 'vpc', ...tagged('elastic-ip') });
        made.addressId = one(got, 'allocationId') || fail('selfhost_cloud_refused');
        made.publicIp = one(got, 'publicIp');
      }
      await call('AssociateAddress', { AllocationId: made.addressId, InstanceId: made.server });
      return made.publicIp;
    },
    async removeServer(made) { await call('TerminateInstances', { 'InstanceId.1': made.server }, { accept: ['InvalidInstanceID.NotFound'] }); },
    async removeAddress(made) { await call('ReleaseAddress', { AllocationId: made.addressId }, { accept: ['InvalidAllocationID.NotFound'] }); },
    async removeFirewall(made) { await call('DeleteSecurityGroup', { GroupId: made.firewall }, { accept: ['InvalidGroup.NotFound'] }); },
  };
}

const CLOUDS = { aws, hetzner, digitalocean };

/** Create the server. Returns { address, serverId, monthly, remove }. A failure after something was made removes it first; if that fails too, `leftBehind` is true. */
export async function createServer({ config, dataBytes, userData, runner = null, fetchImpl = globalThis.fetch, sleep = ms => new Promise(r => setTimeout(r, ms)), tries = 60 }) {
  const cloud = CLOUDS[config.provider](config, fetchImpl, runner), name = selfHostServerName(config.ref), made = {};
  const remove = async () => {
    let ok = true;
    if (made.server) { try { await cloud.removeServer(made); made.server = null; } catch { ok = false; } }
    // The address and the firewall can be given back only once the server is really gone.
    for (let i = 0; ok && (made.addressId || made.firewall) && i < 24; i++) {
      try {
        if (made.addressId) { await cloud.removeAddress(made); made.addressId = null; }
        if (made.firewall) { await cloud.removeFirewall(made); made.firewall = null; }
      } catch { await sleep(5000); }
    }
    return ok && !made.addressId && !made.firewall;
  };
  if (await cloud.exists(name)) fail('selfhost_server_exists');
  const { size, monthly } = await cloud.pick(diskNeededGb(dataBytes));
  try {
    await cloud.create({ name, size, userData, made });
    for (let i = 0; i < tries; i++) {
      // A refusal or an account limit (AWS allows 5 fixed addresses by default) will not change by asking again.
      const address = await cloud.address(made).catch(error => { if (['selfhost_cloud_key_refused', 'selfhost_cloud_account_limit'].includes(error?.code)) throw error; return null; });
      if (address && PUBLIC_V4_RE.test(address)) return { address, serverId: String(made.server), monthly: Math.ceil(monthly), remove };
      await sleep(5000);
    }
    fail('selfhost_no_address');
  } catch (error) {
    if (!await remove()) error.leftBehind = true;
    throw error;
  }
}
