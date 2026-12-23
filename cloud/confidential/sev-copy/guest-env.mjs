#!/usr/bin/env node
/**
 * Guest-side secret handling for the SEV-SNP copy (runs from the pinned checkout).
 *
 *   node guest-env.mjs fetch <out-file>
 *       Metadata token -> Secret Manager `versions/latest:access` -> validate the
 *       KEY=value lines -> DESTROY that secret version -> write <out-file> (0600).
 *       The token never leaves this process. If the destroy fails, a warning is
 *       printed and the run continues (teardown still deletes the secret).
 *
 *   node guest-env.mjs exec <env-file> -- <command> [args...]
 *       Read + remove <env-file>, then run <command> with ONLY: PATH/HOME/locale,
 *       PB_PG_CA (if set), and the allowlisted copy variables from the file.
 *
 * The env file is never run as shell code (no `source`/`set -a`). Values are
 * parsed here as shell-style quoted literals. Errors name a line number and a
 * key, never a value. Nothing here prints a secret.
 */
import { spawn } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync, openSync, fstatSync, writeSync, closeSync } from 'node:fs';
import { constants } from 'node:os';
import { pathToFileURL } from 'node:url';
import { validateElevatedKey } from '../../../utility/supabase-keys.mjs';

/** Variables the bench needs. Everything else in the file is refused. */
export const ALLOWED_KEYS = Object.freeze([
  'SUPABASE_DB_URL', 'SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_ACCESS_TOKEN',
  'PORTABASE_TARGET_DB_URL', 'PORTABASE_TARGET_SUPABASE_URL',
  'PORTABASE_TARGET_SERVICE_ROLE_KEY', 'PORTABASE_TARGET_SECRET_KEY',
]);
export const REQUIRED_KEYS = Object.freeze([
  'SUPABASE_DB_URL', 'SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY',
  'PORTABASE_TARGET_DB_URL', 'PORTABASE_TARGET_SUPABASE_URL',
]);
/** Settings that would write plaintext (private log) or a locker to the guest disk (L8). */
const FORBIDDEN = [/^PORTABASE_FANOUT_PRIVATE_LOG$/, /^PORTABASE_LOCKER/];

const envError = (code, detail) => Object.assign(new Error(detail ? `${code}: ${detail}` : code), { code });

/**
 * Parse one shell-quoted value: concatenation of bare words, '...' and "..."
 * segments. Bare/double-quoted `$`, backticks and unescaped whitespace are
 * refused instead of being expanded.
 */
function parseValue(raw) {
  let out = '', i = 0;
  while (i < raw.length) {
    const c = raw[i];
    if (c === "'") {
      const end = raw.indexOf("'", i + 1);
      if (end < 0) return null;
      out += raw.slice(i + 1, end); i = end + 1;
    } else if (c === '"') {
      i++;
      for (;;) {
        if (i >= raw.length) return null;
        const d = raw[i];
        if (d === '"') { i++; break; }
        if (d === '\\' && i + 1 < raw.length && '"\\$`'.includes(raw[i + 1])) { out += raw[i + 1]; i += 2; continue; }
        if (d === '$' || d === '`') return null;
        out += d; i++;
      }
    } else if (c === '\\') {
      if (i + 1 >= raw.length) return null;
      out += raw[i + 1]; i += 2;
    } else if (/[\s$`;&|<>()]/.test(c)) {
      return null;
    } else { out += c; i++; }
  }
  return out;
}

/** KEY=value lines -> Map. Throws env_parse_error / env_key_* naming the line/key only. */
export function parseEnvText(text) {
  const vars = new Map();
  text.replace(/\r\n/g, '\n').split('\n').forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(trimmed);
    if (!m) throw envError('env_parse_error', `line ${index + 1}`);
    const [, key, raw] = m;
    if (FORBIDDEN.some(rx => rx.test(key))) throw envError('env_key_forbidden', key);
    const value = parseValue(raw);
    if (value === null) throw envError('env_parse_error', `line ${index + 1} (${key})`);
    if (vars.has(key)) throw envError('env_key_duplicate', key);
    vars.set(key, value);
  });
  const unknown = [...vars.keys()].filter(key => !ALLOWED_KEYS.includes(key));
  if (unknown.length) throw envError('env_key_unknown', unknown.join(','));
  const missing = REQUIRED_KEYS.filter(key => !vars.get(key));
  if (missing.length) throw envError('env_key_missing', missing.join(','));
  if (!vars.get('PORTABASE_TARGET_SERVICE_ROLE_KEY') && !vars.get('PORTABASE_TARGET_SECRET_KEY')) {
    throw envError('env_key_missing', 'PORTABASE_TARGET_SERVICE_ROLE_KEY|PORTABASE_TARGET_SECRET_KEY');
  }
  // sb_secret_… or a legacy service_role JWT. A publishable / anon key cannot copy Storage: refuse up front
  // (names the variable only, never the value).
  for (const key of ['SUPABASE_SERVICE_ROLE_KEY', 'PORTABASE_TARGET_SERVICE_ROLE_KEY', 'PORTABASE_TARGET_SECRET_KEY']) {
    if (vars.get(key) && !validateElevatedKey(vars.get(key)).ok) throw envError('env_key_wrong_type', key);
  }
  return vars;
}

/** The whole environment the bench gets. */
export function benchEnv(vars, parent = process.env) {
  const env = {};
  for (const key of ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ']) if (typeof parent[key] === 'string') env[key] = parent[key];
  if (parent.PB_PG_CA) env.PB_PG_CA = parent.PB_PG_CA;
  for (const key of ALLOWED_KEYS) if (vars.has(key)) env[key] = vars.get(key);
  return env;
}

/** Overwrite then unlink (tmpfs: there is no disk block to recover, but don't leave the bytes in the page). */
export function removeSecretFile(path) {
  try {
    const fd = openSync(path, 'r+');
    try { const { size } = fstatSync(fd); if (size) writeSync(fd, Buffer.alloc(size), 0, size, 0); } finally { closeSync(fd); }
  } catch { /* fall through to unlink */ }
  rmSync(path, { force: true });
}

const SECRET_VERSION = /^projects\/[a-z0-9-]+\/secrets\/[A-Za-z0-9_-]+\/versions\/[0-9]+$/;

export async function fetchSecret({ secretName, fetchImpl = globalThis.fetch, warn = m => console.error(m) } = {}) {
  const md = async path => {
    const r = await fetchImpl(`http://metadata.google.internal/computeMetadata/v1/${path}`, { headers: { 'Metadata-Flavor': 'Google' }, redirect: 'error' });
    if (!r.ok) throw envError('metadata_failed', `${path} ${r.status}`);
    return r.text();
  };
  const project = (await md('project/project-id')).trim();
  const secret = secretName || `${(await md('instance/name')).trim()}-env`;
  const { access_token: token } = JSON.parse(await md('instance/service-accounts/default/token'));
  const auth = { Authorization: `Bearer ${token}` };
  const res = await fetchImpl(`https://secretmanager.googleapis.com/v1/projects/${project}/secrets/${secret}/versions/latest:access`, { headers: auth, redirect: 'error' });
  if (!res.ok) throw envError('secret_access_failed', String(res.status));
  const body = await res.json();
  const text = Buffer.from(body.payload.data, 'base64').toString('utf8');
  // M6: destroy the version right after the one read. Failure is a warning, not fatal.
  let destroyed = false;
  if (SECRET_VERSION.test(body.name || '')) {
    try {
      const d = await fetchImpl(`https://secretmanager.googleapis.com/v1/${body.name}:destroy`,
        { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: '{}', redirect: 'error' });
      destroyed = d.ok;
      if (!d.ok) warn(`WARNING: could not destroy secret version (HTTP ${d.status}); it stays readable until teardown.sh deletes the secret`);
    } catch { warn('WARNING: could not destroy secret version (request failed); it stays readable until teardown.sh deletes the secret'); }
  } else warn('WARNING: secret access returned no version name; version NOT destroyed, teardown.sh must delete the secret');
  return { text, destroyed };
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  if (cmd === 'fetch' && rest.length === 1) {
    const { text, destroyed } = await fetchSecret({ secretName: process.env.PBENV_SECRET || '' });
    parseEnvText(text); // validate before anything runs; errors name keys/lines only
    writeFileSync(rest[0], text, { mode: 0o600, flag: 'wx' });
    console.log(`secret fetched and validated${destroyed ? '; secret version destroyed' : ''}`);
    return 0;
  }
  if (cmd === 'exec' && rest.length >= 3 && rest[1] === '--') {
    let text;
    try { text = readFileSync(rest[0], 'utf8'); } finally { removeSecretFile(rest[0]); }
    const env = benchEnv(parseEnvText(text));
    text = null;
    const child = spawn(rest[2], rest.slice(3), { env, stdio: 'inherit', shell: false });
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => child.kill(sig));
    return await new Promise(resolve => {
      child.once('error', () => { console.error('exec failed: command did not start'); resolve(127); });
      child.once('exit', (code, signal) => resolve(code ?? 128 + (constants.signals[signal] || 15)));
    });
  }
  console.error('usage: guest-env.mjs fetch <out-file> | exec <env-file> -- <command> [args...]');
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }, error => {
    const code = typeof error?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) ? error.code : 'guest_env_failed';
    // Messages built in this file carry key names / line numbers / HTTP status only.
    console.error(error?.code === code && /^[a-z_]+(: [A-Za-z0-9_ ,|()/.-]*)?$/.test(error.message) ? error.message : code);
    process.exitCode = 1;
  });
}
