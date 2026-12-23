#!/usr/bin/env node
/**
 * Customer-side client for the enclave's sealed passphrase session.
 *
 *   node cloud/confidential/client.mjs verify-enclave  http://VM_IP:8443 --digest sha256:… [--digest …] --audience …
 *   node cloud/confidential/client.mjs send-passphrase http://VM_IP:8443 --digest sha256:… [--digest …] --audience …
 *   options: [--nonce <10-74 chars>] [--out <dir>] [--jwks jwks.json]
 *
 * Plain HTTP on purpose: integrity and confidentiality come from the attestation token
 * (Google-signed, image digest allowlisted, nonces = [your fresh nonce, sha256(enclave pubkey)])
 * and from sealing to that attested key, not from TLS. A swapped key fails the nonce check.
 * send-passphrase reads PORTABASE_ENCRYPTION_PASSPHRASE or prompts on a TTY; it never prints it.
 * Saves session.jwt and session-report.json (no passphrase) to --out for download/audit.
 */
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertNonce, summarizeClaims, verifyAttestationToken } from './attestation.mjs';
import { receiptFor, seal, sha256Hex, SUITE } from './sealed-box.mjs';

const fail = (code, detail) => { throw Object.assign(new Error(detail ? `${code}: ${detail}` : code), { code }); };
const USAGE = 'usage: client.mjs <verify-enclave|send-passphrase> <url> --digest sha256:… [--digest …] --audience <aud> [--nonce n] [--out dir] [--jwks file]';

export function parseArgs(argv) {
  const options = { digests: [] };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { rest.push(arg); continue; }
    const value = argv[++i];
    if (value === undefined) fail('usage', `${arg} requires a value`);
    if (arg === '--digest') options.digests.push(value);
    else if (['--audience', '--nonce', '--out', '--jwks'].includes(arg)) options[arg.slice(2)] = value;
    else fail('usage', `unknown option ${arg}`);
  }
  [options.command, options.url] = rest;
  if (!['verify-enclave', 'send-passphrase'].includes(options.command) || !options.url || !options.digests.length || !options.audience) fail('usage', USAGE.replace(/^usage: /, ''));
  return options;
}

function baseUrl(url) {
  const parsed = new URL(url);
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) fail('invalid_url');
  return parsed.href.replace(/\/$/, '');
}

/** Fetch /session with a fresh nonce and verify the token binds that nonce and the returned key. */
export async function verifyEnclave({ url, digests, audience, nonce = randomBytes(24).toString('hex'), jwks, fetchImpl = globalThis.fetch, now }) {
  assertNonce(nonce);
  const response = await fetchImpl(`${baseUrl(url)}/session?nonce=${encodeURIComponent(nonce)}`, { redirect: 'error' });
  if (!response.ok) fail('session_unavailable', `HTTP ${response.status}`);
  const session = await response.json();
  if (typeof session?.token !== 'string' || typeof session?.pubkey !== 'string') fail('invalid_session');
  if (session.suite !== undefined && session.suite !== SUITE) fail('unsupported_suite', String(session.suite));
  const pubkey = Buffer.from(session.pubkey, 'base64url');
  if (pubkey.length !== 32) fail('invalid_session_pubkey');
  const publicKeyHash = sha256Hex(pubkey);
  const claims = await verifyAttestationToken(session.token, { expectedDigest: digests, audience, nonces: [nonce, publicKeyHash], jwks, fetchImpl, now });
  return { token: session.token, pubkey, nonce, publicKeyHash, claims };
}

/** Verify, seal the passphrase Buffer to the attested key, POST it, and check the receipt. */
export async function sendPassphrase(options, passphrase) {
  const { url, fetchImpl = globalThis.fetch } = options;
  const verified = await verifyEnclave(options);
  const box = seal(passphrase, verified.pubkey, verified.nonce);
  const response = await fetchImpl(`${baseUrl(url)}/passphrase`, { method: 'POST', redirect: 'error',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nonce: verified.nonce, ...box }) });
  const body = await response.json().catch(() => ({}));
  // 409: the enclave already accepted a passphrase, and it was not this one. Do not trust that run.
  if (!response.ok) fail('passphrase_rejected', `HTTP ${response.status} ${body.error || ''}`.trim());
  const receipt = receiptFor(box.enc);
  if (body.receipt !== receipt) fail('receipt_mismatch');
  return { ...verified, receipt };
}

export function sessionReport(command, { url, nonce, publicKeyHash, claims, receipt }, digests, audience) {
  return {
    kind: 'portabase.confidential-session', version: 1, command, verified: true, url,
    checkedAt: new Date().toISOString(), suite: SUITE, audience, allowedDigests: digests,
    clientNonce: nonce, sessionPublicKeyHash: publicKeyHash,
    ...(receipt ? { passphraseReceipt: receipt, note: 'report.json from this run must list this receipt; attestation.jwt nonces include it.' } : {}),
    attestation: summarizeClaims(claims),
  };
}

export async function saveArtifacts(dir, token, report) {
  const out = resolve(dir);
  if (/^f:/i.test(dir) || /^f:/i.test(out)) fail('refusing_f_drive');  // AGENTS.md: never write to F:
  await mkdir(out, { recursive: true });
  await writeFile(join(out, 'session.jwt'), `${token}\n`, { mode: 0o600 });
  await writeFile(join(out, 'session-report.json'), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  return out;
}

/** Hidden TTY prompt. Returns a Buffer. */
function promptHidden(question) {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) fail('passphrase_required', 'set PORTABASE_ENCRYPTION_PASSPHRASE or run on a TTY');
  return new Promise((resolvePrompt, reject) => {
    const bytes = [];
    stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    const onData = chunk => {
      for (const byte of chunk) {
        if (byte === 3) { cleanup(); return reject(Object.assign(new Error('cancelled'), { code: 'cancelled' })); }
        if (byte === 13 || byte === 10) { cleanup(); const value = Buffer.from(bytes); bytes.fill(0); return resolvePrompt(value); }
        if (byte === 127 || byte === 8) bytes.pop(); else bytes.push(byte);
      }
      chunk.fill(0);
    };
    const cleanup = () => { stdin.off('data', onData); stdin.setRawMode(false); stdin.pause(); stderr.write('\n'); };
    stdin.on('data', onData);
  });
}

async function readPassphrase() {
  const fromEnv = process.env.PORTABASE_ENCRYPTION_PASSPHRASE;
  const passphrase = fromEnv ? Buffer.from(fromEnv, 'utf8') : await promptHidden('Capsule passphrase (hidden): ');
  if (passphrase.length < 16) { passphrase.fill(0); fail('invalid_capsule_passphrase', 'minimum 16 characters'); }
  return passphrase;
}

export async function run(argv) {
  const options = parseArgs(argv);
  const jwks = options.jwks ? JSON.parse(await readFile(options.jwks, 'utf8')) : undefined;
  const common = { url: options.url, digests: options.digests, audience: options.audience, nonce: options.nonce, jwks };
  let result;
  if (options.command === 'verify-enclave') result = await verifyEnclave(common);
  else {
    // Verify first so we never prompt for a passphrase we would not send.
    await verifyEnclave(common);
    const passphrase = await readPassphrase();
    try { result = await sendPassphrase(common, passphrase); } finally { passphrase.fill(0); }
  }
  const report = sessionReport(options.command, { url: options.url, ...result }, options.digests, options.audience);
  const out = await saveArtifacts(options.out || `portabase-session-${Date.now()}`, result.token, report);
  return { report, out };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const { report, out } = await run(process.argv.slice(2));
    console.log(JSON.stringify(report, null, 2));
    console.error(`saved ${join(out, 'session.jwt')} and ${join(out, 'session-report.json')}`);
  } catch (error) {
    console.error(`NOT VERIFIED: ${error.code || 'error'}${error.message && error.message !== error.code ? ` (${error.message})` : ''}`);
    process.exitCode = 1;
  }
}
