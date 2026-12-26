#!/usr/bin/env node
/**
 * Open a Portabase storage capsule (MIT). Needs only Node 18+ and the two small files next to this one
 * (capsule-stream-crypto.mjs, capsule-kdf.mjs); no packages to install.
 *
 *   node open-capsule.mjs <file.zip.pbenc> <out.zip>
 *
 * The capsule password is read from a hidden prompt, or from the environment variable PORTABASE_CAPSULE_PASSWORD
 * (never from the command line, where other programs could see it). The output is the plain .zip; it is never overwritten.
 */
import { existsSync } from 'node:fs';
import { decryptPbencFile } from './capsule-stream-crypto.mjs';

const MESSAGES = {
  capsule_password_required: 'The password must be at least 16 characters.',
  capsule_not_encrypted: 'This file is not a Portabase encrypted capsule (it does not start with the capsule header).',
  capsule_format_unsupported: 'This capsule was made by a newer format version. Get the latest open-capsule.mjs from Portabase.',
  capsule_header_invalid: 'The capsule header is damaged.',
  capsule_decrypt_failed: 'Wrong password, or the file is damaged. Nothing was written.',
  capsule_damaged: 'The file is damaged or was changed after it was made. Nothing was written.',
  capsule_truncated: 'The file is incomplete (cut short). Download it again. Nothing was written.',
};

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    if (!input.isTTY) return reject(Object.assign(new Error('no_terminal'), { code: 'no_terminal' }));
    process.stderr.write(prompt);
    let value = '';
    input.setRawMode(true); input.resume(); input.setEncoding('utf8');
    const onData = ch => {
      for (const c of ch) {
        if (c === '\u0003') { input.setRawMode(false); process.stderr.write('\n'); process.exit(130); }
        if (c === '\r' || c === '\n') { input.setRawMode(false); input.pause(); input.removeListener('data', onData); process.stderr.write('\n'); return resolve(value); }
        if (c === '\u007f' || c === '\b') value = value.slice(0, -1); else value += c;
      }
    };
    input.on('data', onData);
  });
}

const [inPath, outPath, ...rest] = process.argv.slice(2);
if (!inPath || !outPath || rest.length) {
  console.error('Usage: node open-capsule.mjs <file.zip.pbenc> <out.zip>\nThe password is asked for (hidden) or read from STANDBYACCOUNT_CAPSULE_PASSWORD.');
  process.exit(2);
}
if (!existsSync(inPath)) { console.error('Capsule file not found.'); process.exit(2); }
if (existsSync(outPath)) { console.error('The output file already exists; choose a new name (nothing is overwritten).'); process.exit(2); }
try {
  const password = process.env.STANDBYACCOUNT_MASTER_KEY || process.env.STANDBYACCOUNT_CAPSULE_PASSWORD || process.env.PORTABASE_CAPSULE_PASSWORD || await readHidden('Capsule password or runner master key (pbk1_…): ');
  const { plainBytes, plainSha256 } = await decryptPbencFile(inPath, outPath, password);
  console.log(`Opened: ${outPath} (${plainBytes} bytes, SHA-256 ${plainSha256}).`);
} catch (error) {
  console.error(MESSAGES[error?.code] || (error?.code === 'no_terminal' ? 'No terminal for the password prompt: set STANDBYACCOUNT_CAPSULE_PASSWORD or STANDBYACCOUNT_MASTER_KEY.' : 'Could not open the capsule.'));
  process.exit(1);
}
