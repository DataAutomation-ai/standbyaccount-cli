#!/usr/bin/env node
/**
 * Guest-side runner for the confidential key hand-off (replaces Secret Manager + throwaway log key).
 *
 *   PB_RELAY_URL=… PB_RUN_ID=… PB_AGENT_TOKEN=… \
 *   node guest-handoff.mjs run --out <dir> --allow <regex> [--seal <file>]... -- <command> [args...]
 *
 * 1. receiveSecrets(): attested ECDH key, token via gotpm (or Confidential Space socket), relay, open in memory.
 * 2. Runs <command> with ONLY PATH/HOME/locale, PB_PG_CA, allowlisted credentials, and the passphrase env.
 * 3. stdout+stderr are kept in memory, then sealed with the customer's passphrase -> <out>/run.log.sealed.json.
 *    Lines matching --allow (whole line) go to <out>/summary.txt in plaintext; nothing else does.
 * 4. Each --seal file (manifests) is sealed the same way to <file>.sealed.json and the plaintext removed.
 * Nothing here prints a secret. Plaintext never touches disk except what <command> itself writes.
 *
 * DEV/TEST ONLY (operator-trusted). A gotpm token proves a SEV VM, not which code runs on it, so the
 * production browser verifier refuses it (profile `confidential-vm` needs mode 'dev'). Production hand-off
 * runs in the digest-pinned Confidential Space entrypoint: enclave-main.mjs with job.handoff.
 */
import { spawn } from 'node:child_process';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { join, basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { sealWithPassphrase } from '../../../src/lib/key-handoff.js';
import { receiveSecrets, gceTpmTokenProvider, confidentialSpaceTokenProvider, createEventEmitter, lineToEvent } from '../key-handoff-runner.mjs';
import { ALLOWED_KEYS } from './guest-env.mjs';

const MAX_LOG_BYTES = 256 * 1024 * 1024;
const fail = (code, detail) => { throw Object.assign(new Error(detail ? `${code}: ${detail}` : code), { code }); };

export function parseArgs(argv) {
  const opts = { seal: [] };
  const dash = argv.indexOf('--');
  if (argv[0] !== 'run' || dash < 0 || dash === argv.length - 1) fail('usage', 'run --out <dir> --allow <regex> [--seal f] -- cmd');
  for (let i = 1; i < dash; i += 2) {
    const [k, v] = [argv[i], argv[i + 1]];
    if (v === undefined || i + 1 >= dash) fail('usage', `${k} needs a value`);
    if (k === '--out') opts.out = v; else if (k === '--allow') opts.allow = new RegExp(v); else if (k === '--seal') opts.seal.push(v);
    else fail('usage', `unknown option ${k}`);
  }
  if (!opts.out || !opts.allow) fail('usage', '--out and --allow are required');
  opts.command = argv.slice(dash + 1);
  return opts;
}

/** Child env: allowlisted credentials only (unknown keys are refused, by name, never by value). */
export function childEnv(secrets, base = process.env) {
  const env = { PATH: base.PATH || '/usr/local/bin:/usr/bin:/bin', HOME: base.HOME || '/tmp', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8' };
  if (base.PB_PG_CA) env.PB_PG_CA = base.PB_PG_CA;
  for (const [key, value] of Object.entries(secrets.credentials || {})) {
    if (!ALLOWED_KEYS.includes(key)) fail('credential_not_allowed', key);
    if (typeof value !== 'string' || /[\0\r\n]/.test(value)) fail('invalid_credential', key);
    env[key] = value;
  }
  env.PORTABASE_ENCRYPTION_PASSPHRASE = secrets.capsulePassphrase;
  return env;
}

export function summaryLines(text, allow) {
  return text.split(/\r?\n/).filter(line => { const m = allow.exec(line); return m && m[0] === line; });
}

export function runCaptured(command, env, { spawnImpl = spawn, onLine } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawnImpl(command[0], command.slice(1), { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const chunks = []; let size = 0; let truncated = false;
    let partial = '';
    const lines = c => {
      if (!onLine) return;
      const parts = (partial + c.toString('utf8')).split('\n');
      partial = parts.pop().slice(-512);
      for (const part of parts) onLine(part.replace(/\r$/, ''));
    };
    const take = c => { lines(c); if (size + c.length > MAX_LOG_BYTES) { truncated = true; return; } chunks.push(c); size += c.length; };
    child.stdout.on('data', take); child.stderr.on('data', take);
    child.once('error', reject);
    child.once('close', code => resolve({ code: code ?? 1, log: Buffer.concat(chunks), truncated }));
  });
}

export async function sealArtifacts({ out, log, seal, passphrase, allow }) {
  const text = log.toString('utf8');
  await writeFile(join(out, 'summary.txt'), summaryLines(text, allow).join('\n') + '\n', { mode: 0o600 });
  await writeFile(join(out, 'run.log.sealed.json'), JSON.stringify(await sealWithPassphrase(log, passphrase, { label: 'run.log' })), { mode: 0o600 });
  log.fill(0);
  for (const file of seal) {
    let data;
    try { data = await readFile(file); } catch { continue; }
    await writeFile(`${file}.sealed.json`, JSON.stringify(await sealWithPassphrase(data, passphrase, { label: basename(file) })), { mode: 0o600 });
    data.fill(0);
    await rm(file, { force: true });
  }
}

export async function main(argv, env = process.env) {
  const opts = parseArgs(argv);
  const tokenProvider = env.PB_ATTEST_PROFILE === 'confidential-space' ? confidentialSpaceTokenProvider : gceTpmTokenProvider;
  const emit = createEventEmitter({ relayUrl: env.PB_RELAY_URL, runId: env.PB_RUN_ID, agentToken: env.PB_AGENT_TOKEN });
  let finished = false;
  try {
    const { secrets, enclaveKeyHash } = await receiveSecrets({ relayUrl: env.PB_RELAY_URL, runId: env.PB_RUN_ID, agentToken: env.PB_AGENT_TOKEN, tokenProvider, onStage: emit });
    console.log(`key hand-off: received sealed secrets for enclave key ${enclaveKeyHash.slice(0, 16)}…`);
    let queue = Promise.resolve();
    const onLine = line => { const ev = lineToEvent(line); if (ev) queue = queue.then(() => emit(ev.stage, ev)); };
    const { code, log, truncated } = await runCaptured(opts.command, childEnv(secrets, env), { onLine });
    await queue;
    await sealArtifacts({ out: opts.out, log, seal: opts.seal, passphrase: secrets.capsulePassphrase, allow: opts.allow });
    await emit('sealed');
    finished = true;
    await emit(code === 0 ? 'done' : 'failed');
    secrets.capsulePassphrase = ''; secrets.credentials = {};
    console.log(`run log sealed with the customer passphrase: ${join(opts.out, 'run.log.sealed.json')}${truncated ? ' (truncated at 256 MiB)' : ''}`);
    return code;
  } catch (error) {
    // Any throw (attestation, spawn, sealing) must not leave the browser polling forever. Stage only, no error text.
    if (!finished) await emit('failed');
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }, error => {
    console.error(`guest-handoff failed: ${error.code || 'error'}`);
    process.exitCode = 1;
  });
}
