#!/usr/bin/env node
/**
 * Runs a command (default: the Vite dev server) with Portabase's own OAuth app settings in its environment.
 *
 *   node utility/dev-with-oauth.mjs            -> vite
 *   node utility/dev-with-oauth.mjs -- <cmd>   -> any command, e.g. npx netlify-cli dev
 *   node utility/dev-with-oauth.mjs --check    -> prints which settings resolved (names only), runs nothing
 *
 * The values come from AWS Secrets Manager `secrets-bundle` (us-east-1) and go only into the child process's memory:
 * nothing is written to disk, printed, or put in a file. Values for VITE_* names are public client IDs by design;
 * client secrets have no VITE_ name and stay server-side.
 */
import { execFileSync, spawn } from 'node:child_process';

// env name -> key in `secrets-bundle`
const MAP = Object.freeze({
  SUPABASE_SOURCE_OAUTH_CLIENT_ID: 'portabase-supabase-source-oauth-client-id',
  SUPABASE_SOURCE_OAUTH_CLIENT_SECRET: 'portabase-supabase-source-oauth-client-secret',
  SUPABASE_DEST_OAUTH_CLIENT_ID: 'portabase-supabase-oauth-client-id',
  SUPABASE_DEST_OAUTH_CLIENT_SECRET: 'portabase-supabase-oauth-client-secret',
  VITE_DROPBOX_APP_KEY: 'portabase-dropbox-app-key',
  VITE_GOOGLE_DRIVE_CLIENT_ID: 'portabase-google-oauth-client-id',
});
const FIXED = Object.freeze({ PB_SEALED_OAUTH_ENABLED: 'true' });

function loadBundle() {
  try {
    const text = execFileSync('aws', ['secretsmanager', 'get-secret-value', '--secret-id', 'secrets-bundle', '--region', 'us-east-1', '--query', 'SecretString', '--output', 'text'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
    return JSON.parse(text);
  } catch {
    console.error('BLOCKED: could not read secrets-bundle from AWS Secrets Manager (check AWS auth).');
    process.exit(2);
  }
}

const args = process.argv.slice(2);
const bundle = loadBundle();
const extra = {};
const missing = [];
for (const [name, key] of Object.entries(MAP)) {
  const v = bundle[key];
  if (typeof v === 'string' && v.trim()) extra[name] = v.trim(); else missing.push(name);
}
Object.assign(extra, FIXED);

if (args.includes('--check')) {
  console.log('resolved:', Object.keys(extra).join(', '));
  console.log('missing :', missing.join(', ') || '(none)');
  if (extra.SUPABASE_SOURCE_OAUTH_CLIENT_ID && extra.SUPABASE_SOURCE_OAUTH_CLIENT_ID === extra.SUPABASE_DEST_OAUTH_CLIENT_ID) console.log('WARNING: source and destination point at the same app; the copier refuses that.');
  process.exit(0);
}

const sep = args.indexOf('--');
const cmd = sep >= 0 ? args.slice(sep + 1) : ['npx', 'vite'];
const child = spawn(cmd[0], cmd.slice(1), { stdio: 'inherit', shell: process.platform === 'win32', env: { ...process.env, ...extra } });
child.on('exit', code => process.exit(code ?? 0));
