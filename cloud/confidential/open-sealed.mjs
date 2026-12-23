#!/usr/bin/env node
/**
 * Decrypt a passphrase-sealed artifact (run.log.sealed.json, *.manifest.json.sealed.json).
 *   node cloud/confidential/open-sealed.mjs <file.sealed.json> [--out <plain-file>]
 * Passphrase: PORTABASE_ENCRYPTION_PASSPHRASE or a hidden TTY prompt. Never printed.
 */
import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { openWithPassphrase } from '../../src/lib/key-handoff.js';

async function promptHidden(q) {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) throw Object.assign(new Error('passphrase_required'), { code: 'passphrase_required' });
  stderr.write(q); stdin.setRawMode(true); stdin.resume();
  let value = '';
  return new Promise(resolve => stdin.on('data', function on(chunk) {
    for (const ch of chunk.toString('utf8')) {
      if (ch === '\r' || ch === '\n') { stdin.off('data', on); stdin.setRawMode(false); stdin.pause(); stderr.write('\n'); return resolve(value); }
      if (ch === '\u0003') process.exit(130);
      value = ch === '\u007f' ? value.slice(0, -1) : value + ch;
    }
  }));
}

export async function openFile(path, passphrase) {
  return openWithPassphrase(JSON.parse(await readFile(path, 'utf8')), passphrase);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, flag, out] = process.argv.slice(2);
  try {
    if (!file || (flag && flag !== '--out') || (flag && !out)) throw Object.assign(new Error('usage'), { code: 'usage: open-sealed.mjs <file> [--out plain]' });
    const passphrase = process.env.PORTABASE_ENCRYPTION_PASSPHRASE || await promptHidden('Capsule passphrase (hidden): ');
    const plain = await openFile(file, passphrase);
    if (out) await writeFile(out, plain, { mode: 0o600 }); else process.stdout.write(plain);
  } catch (error) {
    console.error(`could not open: ${error.code || 'error'}`);
    process.exitCode = 1;
  }
}
