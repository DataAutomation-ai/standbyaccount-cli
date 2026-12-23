#!/usr/bin/env node
/**
 * pb-nitro parent agent: runs on the single-use EC2 parent. Its whole job:
 * serve the CONNECT tunnel and the control channel to the enclave (via the
 * socat vsock bridges from boot), fetch the measured EIF, start the
 * enclave, enforce the run deadline, and terminate this parent afterwards.
 * It never sees a plaintext credential: the job envelope stays wrapped, all
 * tunnel payloads are TLS/Postgres ciphertext, and progress lines are
 * ids/codes only. Instance-initiated shutdown is "terminate", so powering
 * off deletes the parent and its disk.
 */
import { createServer } from 'node:net';
import { execFile, spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { CloudWatchLogsClient } from '@aws-sdk/client-cloudwatch-logs';
import { createAllowlist } from '../lib/allowlist.mjs';
import { createCloudWatchLogSink } from '../lib/cloudwatch-sink.mjs';
import { createTunnelServer } from '../lib/tunnel.mjs';
import { onControlMessages, sendControl } from '../lib/control.mjs';

const fail = code => Object.assign(new Error(code), { code });
const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const safeCode = value => (typeof value === 'string' && CODE_RE.test(value) ? value : 'unknown');
export const logLine = entry => JSON.stringify({ at: new Date().toISOString(), ...entry });

export function parseParentConfig(text) {
  const config = JSON.parse(String(text || ''));
  if (config?.v !== 1 || !/^[a-z0-9-]{1,40}$/.test(config.jobId || '') || !config.envelope || !config.eif?.pcr0) throw fail('bad_parent_config');
  return config;
}

/** Short-lived role credentials for the enclave's KMS calls, via IMDSv2. */
export async function fetchRoleCredentials({ fetchImpl = globalThis.fetch, metadataBase = 'http://169.254.169.254' } = {}) {
  const tokenResponse = await fetchImpl(`${metadataBase}/latest/api/token`, { method: 'PUT', headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '300' } });
  if (!tokenResponse.ok) throw fail('imds_token_failed');
  const headers = { 'X-aws-ec2-metadata-token': await tokenResponse.text() };
  const roleResponse = await fetchImpl(`${metadataBase}/latest/meta-data/iam/security-credentials/`, { headers });
  if (!roleResponse.ok) throw fail('imds_role_failed');
  const role = (await roleResponse.text()).trim();
  const credsResponse = await fetchImpl(`${metadataBase}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers });
  if (!credsResponse.ok) throw fail('imds_credentials_failed');
  const creds = await credsResponse.json();
  if (!creds?.AccessKeyId || !creds?.SecretAccessKey || !creds?.Token) throw fail('imds_credentials_failed');
  return { accessKeyId: creds.AccessKeyId, secretAccessKey: creds.SecretAccessKey, sessionToken: creds.Token, expiration: creds.Expiration || null };
}

const run = (command, args) => new Promise((resolve, reject) => {
  execFile(command, args, { maxBuffer: 4 * 1024 * 1024 }, (error, stdout) => (error ? reject(error) : resolve(String(stdout))));
});

export function createParentAgent({
  config,
  fetchCredentials = fetchRoleCredentials,
  downloadEif,
  startEnclave,
  stopEnclave = async () => {},
  poweroff = () => spawn('shutdown', ['-h', 'now'], { detached: true }).unref(),
  log = line => console.log(logLine(line)),
  cloudWatchSink = null,
  timers = { setTimeout, clearTimeout },
} = {}) {
  if (!config?.jobId) throw fail('bad_parent_config');
  const isAllowed = createAllowlist({ exactHosts: config.allowlistHosts || [], region: config.region });
  const tunnel = createTunnelServer({ isAllowed });
  let controlSocket = null;
  let finished = false;
  let deadline = null;

  const emitLog = entry => {
    const record = { jobId: config.jobId, region: config.region, ...entry };
    log(record);
    cloudWatchSink?.emit?.(record);
  };

  const shutdown = async reason => {
    if (finished) return;
    finished = true;
    if (deadline) timers.clearTimeout(deadline);
    emitLog({ source: 'ec2_parent', event: 'parent_shutdown', code: safeCode(reason) });
    try { await stopEnclave(); } catch { /* termination proceeds regardless */ }
    controlSocket?.destroy();
    tunnel.close();
    control.close();
    try { await cloudWatchSink?.flush?.(); } catch { /* never block termination */ }
    poweroff();
  };

  const control = createServer(socket => {
    if (controlSocket) { socket.destroy(); return; } // one enclave, one control channel
    controlSocket = socket;
    onControlMessages(socket, async message => {
      try {
        if (message.type === 'hello') {
          // One image serves every job, so a fresh enclave does not know its job yet: it learns it here.
          // The job is bound by the envelope itself (job id is the AES-GCM AAD), not by this greeting.
          if (message.jobId && message.jobId !== 'unknown' && message.jobId !== config.jobId) throw fail('job_mismatch');
          emitLog({ source: 'enclave', event: 'enclave_connected', pcr0: config.eif?.pcr0 });
          sendControl(socket, { type: 'job-envelope', jobId: config.jobId, region: config.region, kmsKeyId: config.kmsKeyId, envelope: config.envelope, maxRunSeconds: config.maxRunSeconds });
        } else if (message.type === 'role-credentials-request') {
          sendControl(socket, { type: 'role-credentials', credentials: await fetchCredentials() });
        } else if (message.type === 'progress') {
          emitLog({ source: 'enclave', event: 'enclave_progress', phase: safeCode(message.phase), code: safeCode(message.code) });
        } else if (message.type === 'finished' || message.type === 'failed' || message.type === 'terminate') {
          emitLog({ source: 'enclave', event: 'enclave_done', code: safeCode(message.code || message.type) });
          await shutdown(message.type);
        }
      } catch (error) {
        emitLog({ source: 'ec2_parent', event: 'control_error', code: safeCode(error?.code) });
        try { sendControl(socket, { type: 'error', code: safeCode(error?.code) }); } catch { /* socket may be gone */ }
      }
    }, error => emitLog({ source: 'ec2_parent', event: 'control_protocol_error', code: safeCode(error?.code) }));
    // The enclave holds this channel open for its whole run and connects once. If it closes with no finished/failed
    // message the enclave is gone, so stop now rather than idle (and bill) until the run deadline.
    socket.on('close', () => {
      if (controlSocket !== socket) return;
      controlSocket = null;
      void shutdown('enclave_lost');
    });
    socket.on('error', () => socket.destroy());
  });

  return {
    tunnel,
    control,
    async start({ controlPort = 5000, tunnelPort = 5001 } = {}) {
      await Promise.all([
        new Promise(resolve => control.listen(controlPort, '127.0.0.1', resolve)),
        new Promise(resolve => tunnel.listen(tunnelPort, '127.0.0.1', resolve)),
      ]);
      deadline = timers.setTimeout(() => { void shutdown('max_run_exceeded'); }, (config.maxRunSeconds + 300) * 1000);
      emitLog({ source: 'ec2_parent', event: 'parent_booted', pcr0: config.eif?.pcr0 });
      const eifPath = await downloadEif(config);
      emitLog({ source: 'ec2_parent', event: 'eif_downloaded', pcr0: config.eif?.pcr0 });
      const startedId = await startEnclave({ config, eifPath });
      emitLog({ source: 'ec2_parent', event: 'enclave_started', pcr0: config.eif?.pcr0, ...(typeof startedId === 'string' ? { enclaveId: startedId } : {}) });
    },
    shutdown,
  };
}

async function productionDownloadEif(config) {
  const target = '/var/lib/pb-nitro/copier.eif';
  const s3 = new S3Client({ region: config.region });
  const object = await s3.send(new GetObjectCommand({ Bucket: config.eif.bucket, Key: config.eif.key }));
  const { createWriteStream } = await import('node:fs');
  const { pipeline } = await import('node:stream/promises');
  await pipeline(object.Body, createWriteStream(target, { mode: 0o400 }));
  return target;
}

async function productionStartEnclave({ config, eifPath }) {
  const out = await run('nitro-cli', [
    'run-enclave', '--eif-path', eifPath,
    '--cpu-count', String(config.enclave.cpuCount), '--memory', String(config.enclave.memoryMiB),
    '--enclave-cid', String(config.enclave.cid),
  ]);
  const parsed = JSON.parse(out);
  if (!parsed?.EnclaveID) throw fail('enclave_start_failed');
  return parsed.EnclaveID;
}

async function main() {
  const flag = process.argv.indexOf('--config');
  const config = parseParentConfig(await readFile(flag > 0 ? process.argv[flag + 1] : '/etc/pb-nitro/parent-config.json', 'utf8'));
  let enclaveId = null;
  const cwClient = new CloudWatchLogsClient({ region: config.region });
  const cloudWatchSink = createCloudWatchLogSink({ cwClient, jobId: config.jobId, region: config.region });
  const agent = createParentAgent({
    config,
    cloudWatchSink,
    downloadEif: productionDownloadEif,
    startEnclave: async args => { enclaveId = await productionStartEnclave(args); return enclaveId; },
    stopEnclave: async () => { if (enclaveId) await run('nitro-cli', ['terminate-enclave', '--enclave-id', enclaveId]); },
  });
  await agent.start();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.log(logLine({ event: 'parent_failed', code: safeCode(error?.code) }));
    spawn('shutdown', ['-h', '+1'], { detached: true }).unref();
    process.exitCode = 1;
  });
}
