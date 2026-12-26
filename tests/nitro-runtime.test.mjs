import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, connect } from 'node:net';
import { createSocket } from 'node:dgram';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { GenerateDataKeyCommand } from '@aws-sdk/client-kms';
import { DescribeInstancesCommand, RunInstancesCommand, TerminateInstancesCommand } from '@aws-sdk/client-ec2';
import { configFromEnv, validateLaunch } from '../cloud/nitro/launcher/validate.mjs';
import { createLauncher } from '../cloud/nitro/launcher/launcher.mjs';
import { createParentAgent, parseParentConfig } from '../cloud/nitro/parent/agent.mjs';
import { connectControl, refusalForJob } from '../cloud/nitro/enclave/supervisor.mjs';
import { createEnclaveNetwork } from '../cloud/nitro/enclave/network.mjs';
import { createTunnelServer } from '../cloud/nitro/lib/tunnel.mjs';
import { createAllowlist } from '../cloud/nitro/lib/allowlist.mjs';
import { cborEncode } from '../src/lib/nitro-cbor.js';
import { nitroUserData } from '../src/lib/nitro-attestation.js';

const PCR0 = 'ab'.repeat(48);
const listen = server => new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

const ENV = {
  PB_NITRO_ACCOUNT_ID: '899867382621',
  PB_NITRO_PARENT_AMI_BY_REGION: JSON.stringify({ 'us-east-1': 'ami-test' }),
  PB_NITRO_SUBNET_BY_REGION: JSON.stringify({ 'us-east-1': 'subnet-test' }),
  PB_NITRO_SG_BY_REGION: JSON.stringify({ 'us-east-1': 'sg-test' }),
  PB_NITRO_KMS_KEY_BY_REGION: JSON.stringify({ 'us-east-1': 'key-test' }),
  PB_NITRO_EIF_BUCKET_BY_REGION: JSON.stringify({ 'us-east-1': 'pb-nitro-test' }),
  PB_NITRO_ALLOWED_PCR0: PCR0,
  PB_NITRO_INSTANCE_PROFILE: 'pb-nitro-parent',
  PB_NITRO_AGENT_BUNDLE_SHA256: 'cd'.repeat(32),
};

test('launcher config refuses any account but the owner-approved exception scope', () => {
  assert.throws(() => configFromEnv({ ...ENV, PB_NITRO_ACCOUNT_ID: '111122223333' }), /invalid_config: PB_NITRO_ACCOUNT_ID/);
  const config = configFromEnv(ENV);
  assert.deepEqual([...config.regions], ['us-east-1']);
  const body = { jobId: 'cp-test1', zone: 'us-east-1', imageDigest: PCR0, machine: 'm6a.xlarge', maxRunSeconds: 5400, secretPayload: JSON.stringify({ jobId: 'cp-test1', options: {} }) };
  const xlargePlan = validateLaunch(body, config);
  assert.equal(xlargePlan.region, 'us-east-1', 'zone carries the AWS region on this provider');
  assert.equal(xlargePlan.cpuCount, 2, '4-vCPU .xlarge host defaults to 2 enclave vCPUs');
  assert.equal(xlargePlan.memoryMiB, 12288, '16 GiB .xlarge host defaults to 12 GiB enclave RAM');
  assert.throws(() => validateLaunch({ ...body, enclaveCpuCount: 4 }, config), /invalid_enclave_cpu/);
  assert.throws(() => validateLaunch({ ...body, enclaveMemoryMiB: 24576 }, config), /invalid_enclave_memory/);
  const twoXPlan = validateLaunch({ ...body, machine: 'm6i.2xlarge' }, config);
  assert.equal(twoXPlan.cpuCount, 4);
  assert.equal(twoXPlan.memoryMiB, 24576);
  assert.throws(() => validateLaunch({ ...body, imageDigest: '00'.repeat(48) }, config), /image_not_allowed/);
  const scheduled = { ...body, secretPayload: JSON.stringify({ jobId: 'cp-test1', options: { selectionStore: { bucket: 'x' } } }) };
  assert.throws(() => validateLaunch(scheduled, config), /nitro_bundles_not_yet/, 'Google-bundle-gated jobs refuse definitely');
});

function fakes() {
  const calls = [];
  const kms = { async send(command) {
    calls.push(command.constructor.name);
    if (command instanceof GenerateDataKeyCommand) return { Plaintext: randomBytes(32), CiphertextBlob: randomBytes(40) };
    throw new Error('unexpected kms command');
  } };
  const instances = [{ InstanceId: 'i-test123', State: { Name: 'running' }, Tags: [{ Key: 'pb:expires', Value: '1' }] }];
  const ec2 = { calls: [], async send(command) {
    this.calls.push(command);
    if (command instanceof RunInstancesCommand) return { Instances: instances };
    if (command instanceof DescribeInstancesCommand) return { Reservations: [{ Instances: instances }] };
    if (command instanceof TerminateInstancesCommand) return {};
    throw new Error('unexpected ec2 command');
  } };
  return { kms, ec2, calls };
}

test('launcher seals the job secret and launches a tagged single-use enclave parent', async () => {
  const config = configFromEnv(ENV);
  const { kms, ec2 } = fakes();
  const launcher = createLauncher({ config, ec2ForRegion: () => ec2, kmsForRegion: () => kms, now: () => 1_766_000_000_000 });
  const secretText = JSON.stringify({ version: 1, jobId: 'cp-test1', jobToken: 'TOPSECRET-TOKEN', callbackUrl: 'https://standbyaccount.com/api/cloud/copy/callback', options: {} });
  const out = await launcher.launch({ jobId: 'cp-test1', zone: 'us-east-1', imageDigest: PCR0, machine: 'm6i.2xlarge', maxRunSeconds: 5400, secretPayload: secretText });
  assert.equal(out.instanceId, 'i-test123');
  const run = ec2.calls.find(call => call instanceof RunInstancesCommand);
  assert.equal(run.input.EnclaveOptions.Enabled, true);
  assert.equal(run.input.InstanceInitiatedShutdownBehavior, 'terminate');
  assert.equal(run.input.MetadataOptions.HttpTokens, 'required');
  const userData = Buffer.from(run.input.UserData, 'base64').toString('utf8');
  assert.ok(!userData.includes('TOPSECRET-TOKEN'), 'parent user-data never carries the plaintext job secret');
  assert.ok(userData.includes('wrappedDek'), 'only the KMS envelope rides along');
  assert.ok(userData.includes('nitro-enclaves-allocator'));
  assert.deepEqual(await launcher.status({ jobId: 'cp-test1', zone: 'us-east-1' }), { jobId: 'cp-test1', exists: true, state: 'running', zone: 'us-east-1', region: 'us-east-1' });
  assert.deepEqual(await launcher.delete({ jobId: 'cp-test1', zone: 'us-east-1' }), { jobId: 'cp-test1', terminated: 1 });
  assert.deepEqual(await launcher.janitor(), { terminated: 1 }, 'expired tagged parents are swept');
});

test('launcher smoke result rejects a fabricated attestation signature', async () => {
  const config = configFromEnv(ENV);
  const { kms, ec2 } = fakes();
  const launcher = createLauncher({ config, ec2ForRegion: () => ec2, kmsForRegion: () => kms, now: () => 1_766_000_000_000 });
  const der = Buffer.from(readFileSync(new URL('../cloud/nitro/aws-nitro-root-g1.pem', import.meta.url), 'utf8').replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  const nonces = ['pb-job:cp-test1', 'pb-sha:' + 'ef'.repeat(32)];
  const payload = cborEncode(new Map([
    ['module_id', 'i-test'], ['digest', 'SHA384'], ['timestamp', 1_766_000_000_000],
    ['pcrs', new Map([[0, Buffer.from(PCR0, 'hex')]])],
    ['certificate', new Uint8Array(der)], ['cabundle', [new Uint8Array(der)]],
    ['nonce', new Uint8Array(32)], ['user_data', nitroUserData('https://launcher.example', nonces)],
  ]));
  const cose = cborEncode([new Uint8Array([0xa1, 0x01, 0x25]), new Map(), payload, new Uint8Array(96)]);
  await assert.rejects(
    launcher.result({ event: 'smoke', jobId: 'cp-test1', sha256: 'ef'.repeat(32), attestationToken: 'nitro1.' + Buffer.from(cose).toString('base64url') }),
    /bad_attestation_signature|attestation_nonce_mismatch/,
  );
});

test('parent agent serves envelope + credentials over control and powers off on finish', async () => {
  const config = parseParentConfig(JSON.stringify({
    v: 1, jobId: 'cp-test1', region: 'us-east-1', accountId: '899867382621', kmsKeyId: 'key-test',
    envelope: { v: 1, jobId: 'cp-test1', wrappedDek: 'AA==' },
    eif: { bucket: 'b', key: 'eif/x.eif', pcr0: PCR0 },
    agentBundle: { bucket: 'b', key: 'agent.tgz', sha256: 'cd'.repeat(32) },
    enclave: { cpuCount: 4, memoryMiB: 24576, cid: 16 },
    maxRunSeconds: 5400, allowlistHosts: ['standbyaccount.com'], expiresAtEpochSeconds: 9999999999,
  }));
  let poweredOff = 0;
  let stopped = 0;
  const agent = createParentAgent({
    config,
    fetchCredentials: async () => ({ accessKeyId: 'AKID', secretAccessKey: 'secret', sessionToken: 'tok', expiration: null }),
    downloadEif: async () => '/tmp/copier.eif',
    startEnclave: async () => {},
    stopEnclave: async () => { stopped += 1; },
    poweroff: () => { poweredOff += 1; },
    log: () => {},
  });
  const controlPort = await listen(agent.control);
  const tunnelPort = await listen(agent.tunnel);
  assert.ok(controlPort && tunnelPort);
  const channel = await connectControl({ port: controlPort });
  const announced = await channel.request({ type: 'hello', jobId: 'cp-test1' }, 'job-envelope');
  assert.equal(announced.envelope.wrappedDek, 'AA==');
  const creds = await channel.request({ type: 'role-credentials-request' }, 'role-credentials');
  assert.equal(creds.credentials.accessKeyId, 'AKID');
  channel.send({ type: 'finished' });
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(stopped, 1);
  assert.equal(poweredOff, 1);
});

test('parent agent powers off when the enclave disappears without a result, once', async () => {
  const config = parseParentConfig(JSON.stringify({
    v: 1, jobId: 'cp-test1', region: 'us-east-1', envelope: { v: 1 }, eif: { pcr0: PCR0 }, maxRunSeconds: 5400, allowlistHosts: [],
  }));
  let poweredOff = 0;
  const events = [];
  const agent = createParentAgent({
    config, downloadEif: async () => '', startEnclave: async () => {}, poweroff: () => { poweredOff += 1; }, log: entry => events.push(entry),
  });
  const socket = connect({ host: '127.0.0.1', port: await listen(agent.control) });
  await new Promise(resolve => socket.once('connect', resolve));
  assert.equal(poweredOff, 0);
  socket.destroy();
  for (let i = 0; i < 100 && !poweredOff; i += 1) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(poweredOff, 1);
  assert.deepEqual(events.filter(entry => entry.event === 'parent_shutdown').map(entry => entry.code), ['enclave_lost']);
});

test('enclave network: DNS alias decides the tunnel hostname end-to-end', async () => {
  const echo = createServer(socket => socket.pipe(socket));
  const echoPort = await listen(echo);
  const tunnel = createTunnelServer({
    isAllowed: createAllowlist({ exactHosts: ['db.example.test'], region: 'us-east-1' }),
    dial: async () => connect({ host: '127.0.0.1', port: echoPort }),
  });
  const bridgePort = await listen(tunnel);
  const network = createEnclaveNetwork({
    tunnelBridgePort: bridgePort,
    forwardPorts: [{ listenPort: 15432, remotePort: 5432 }],
  });
  await network.start({ dnsPort: 0 });
  let socket;
  try {
    const alias = network.aliases.aliasFor('db.example.test');
    // Ask the real DNS responder over UDP, like the system resolver would.
    const labels = ['db', 'example', 'test'];
    const qname = Buffer.concat([...labels.map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])), Buffer.from([0])]);
    const query = Buffer.concat([Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]), qname, Buffer.from([0, 1, 0, 1])]);
    const udp = createSocket('udp4');
    const answer = await new Promise((resolve, reject) => {
      udp.once('message', resolve);
      udp.once('error', reject);
      udp.send(query, network.dns.address().port, '127.0.0.1');
    });
    udp.close();
    assert.equal([...answer.subarray(answer.length - 4)].join('.'), alias);
    // Dial the alias:port like psql/pg would after resolving the hostname.
    socket = connect({ host: alias, port: 15432 });
    const echoed = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('echo_timeout')), 2000);
      socket.once('data', chunk => { clearTimeout(timer); resolve(chunk.toString()); });
      socket.once('error', error => { clearTimeout(timer); reject(error); });
      socket.once('close', () => { clearTimeout(timer); reject(new Error('socket_closed_before_echo')); });
    });
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
    });
    socket.write('through-the-enclave');
    assert.equal(await echoed, 'through-the-enclave');
  } finally {
    socket?.destroy();
    await network.stop();
    tunnel.closeAllConnections?.();
    echo.closeAllConnections?.();
    await Promise.all([
      new Promise(resolve => tunnel.close(resolve)),
      new Promise(resolve => echo.close(resolve)),
    ]);
  }
});

test('supervisor phase gate refuses Google-bundle-gated job options', () => {
  assert.equal(refusalForJob({ options: {} }), null);
  assert.equal(refusalForJob({ options: { selectionStore: {} } }), 'nitro_bundles_not_yet');
  assert.equal(refusalForJob({ options: { schedule: {} } }), 'nitro_bundles_not_yet');
});
