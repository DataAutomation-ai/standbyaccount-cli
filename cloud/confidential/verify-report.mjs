#!/usr/bin/env node
/**
 * Independent verification of a Confidential Space run.
 *
 *   node cloud/confidential/verify-report.mjs attestation.jwt --digest sha256:… --nonce … \
 *     [--audience https://portabase.dev/confidential-report] [--report report.json] [--jwks jwks.json]
 *     [--receipt <passphraseReceipt from client.mjs send-passphrase>]
 *
 * Checks Google's signature (JWKS fetched live unless --jwks), TDX/secure-boot/
 * non-debug/STABLE claims, the expected image digest, and the nonce. With
 * --report, also checks report.json agrees with the token, including the attested
 * session key hash and passphrase receipt. --receipt proves the enclave used YOUR
 * sealed passphrase, not one submitted by someone else. Exit 0 = verified.
 */
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { summarizeClaims, verifyAttestationToken } from './attestation.mjs';

const DEFAULT_AUDIENCE = 'https://portabase.dev/confidential-report';

export function parseArgs(argv) {
  const options = { audience: DEFAULT_AUDIENCE };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const value = argv[++i];
      if (value === undefined) throw new Error(`${arg} requires a value`);
      options[arg.slice(2)] = value;
    } else rest.push(arg);
  }
  options.token = rest[0];
  if (!options.token || !options.digest || !options.nonce) {
    throw new Error('usage: verify-report.mjs attestation.jwt --digest sha256:... --nonce ... [--audience ...] [--report report.json] [--jwks jwks.json] [--receipt hex]');
  }
  return options;
}

export async function verifyReport(options, { fetchImpl } = {}) {
  const token = (await readFile(options.token, 'utf8')).trim();
  const jwks = options.jwks ? JSON.parse(await readFile(options.jwks, 'utf8')) : undefined;
  const report = options.report ? JSON.parse(await readFile(options.report, 'utf8')) : null;
  // The enclave binds the session key and the accepted sealed box into the report token's nonces.
  const session = report?.passphraseSource?.sealedSession ?? report?.passphraseSource?.keyHandoff;
  const sessionNonces = session ? [session.sessionPublicKeyHash, session.passphraseReceipt] : [];
  if (options.receipt && report && session?.passphraseReceipt !== options.receipt) {
    throw Object.assign(new Error('receipt_mismatch'), { code: 'receipt_mismatch' });
  }
  const claims = await verifyAttestationToken(token, { expectedDigest: options.digest, audience: options.audience,
    nonces: [options.nonce, ...sessionNonces, ...(options.receipt ? [options.receipt] : [])], jwks, fetchImpl });
  const summary = summarizeClaims(claims);
  if (report) {
    if (report.imageDigest !== options.digest) throw Object.assign(new Error('report_digest_mismatch'), { code: 'report_digest_mismatch' });
    if (report.nonce !== options.nonce) throw Object.assign(new Error('report_nonce_mismatch'), { code: 'report_nonce_mismatch' });
    if (JSON.stringify(report.passphrase ?? null) !== 'null') throw Object.assign(new Error('report_contains_passphrase'), { code: 'report_contains_passphrase' });
  }
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const summary = await verifyReport(parseArgs(process.argv.slice(2)));
    console.log(JSON.stringify({ verified: true, ...summary }, null, 2));
  } catch (error) {
    console.error(`NOT VERIFIED: ${error.message}`);
    process.exitCode = 1;
  }
}
