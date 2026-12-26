/**
 * The customer's runner key (docs/RUNNER-KEY-SCHEDULE-PLAN.md). Shared by the sealed copier and the browser.
 *
 * - The copier generates it inside the attested machine on a customer's first run (or uses the one the customer
 *   brings back), and seals it to the customer's browser: PortaBase.dev only ever relays ciphertext.
 * - It encrypts the run log (and later the incremental Storage cache). PortaBase.dev keeps no copy and cannot recover it.
 * - A lost key loses nothing in Supabase or the capsules: the next run starts over with a new key.
 *
 * Format: "pbk1_" + base64url(32 random bytes). The key id (fingerprint) is safe to show and store.
 */
const te = new TextEncoder();
const td = new TextDecoder();
const subtle = () => globalThis.crypto.subtle;
const fail = code => { throw Object.assign(new Error(code), { code }); };

export const RUNNER_KEY_PREFIX = 'pbk1_';
export const RUN_LOG_FORMAT = 'portabase-run-log-v1';
const RUNNER_KEY_RE = /^pbk1_[A-Za-z0-9_-]{43}$/;
/** Ciphertext cap for one run log (the relay refuses more). The copier trims the oldest lines to fit. */
export const MAX_LOG_CIPHERTEXT = 192 * 1024;

const b64url = bytes => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};
const fromB64url = text => {
  const s = String(text).replaceAll('-', '+').replaceAll('_', '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
};
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

/** A new runner key (only the copier calls this in production). */
export function generateRunnerKey() {
  return RUNNER_KEY_PREFIX + b64url(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

/** true for a well-formed runner key (whitespace around it is ignored by callers that trim). */
export const isRunnerKey = text => typeof text === 'string' && RUNNER_KEY_RE.test(text);

/** The key's raw 32 bytes, or a thrown invalid_runner_key. */
function keyBytes(text) {
  if (!isRunnerKey(text)) fail('invalid_runner_key');
  const raw = fromB64url(text.slice(RUNNER_KEY_PREFIX.length));
  if (raw.length !== 32) fail('invalid_runner_key');
  return raw;
}

/** Public fingerprint of a key, "pbk-" + 16 hex. Safe to show, store and compare; reveals nothing about the key. */
export async function runnerKeyId(text) {
  return `pbk-${hex(await subtle().digest('SHA-256', te.encode(`portabase-runner-key-id|${text}`))).slice(0, 16)}`;
}

async function logKey(text, runId) {
  const ikm = await subtle().importKey('raw', keyBytes(text), 'HKDF', false, ['deriveKey']);
  return subtle().deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: te.encode(`${RUN_LOG_FORMAT}|salt`), info: te.encode(`${RUN_LOG_FORMAT}|${runId}`) },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/**
 * Encrypt a run log (array of strings) with the runner key. Keeps the newest lines when the result would exceed
 * MAX_LOG_CIPHERTEXT. Returns the only thing that leaves the copier: { format, runId, keyId, iv, ciphertext }.
 */
export async function encryptRunLog({ runId, lines, runnerKey }) {
  const key = await logKey(runnerKey, runId);
  let kept = (lines || []).map(String);
  for (;;) {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const body = te.encode(JSON.stringify({ runId, lines: kept }));
    const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(`${RUN_LOG_FORMAT}|${runId}`) }, key, body));
    const ciphertext = b64url(ct);
    if (ciphertext.length <= MAX_LOG_CIPHERTEXT || kept.length <= 1) {
      return { format: RUN_LOG_FORMAT, runId, keyId: await runnerKeyId(runnerKey), iv: b64url(iv), ciphertext };
    }
    kept = [`… ${kept.length - Math.floor(kept.length / 2)} earlier lines trimmed to fit`, ...kept.slice(Math.floor(kept.length / 2))];
  }
}

/** Open a run log with the runner key. Throws wrong_runner_key when the key does not match, run_log_unreadable otherwise. */
export async function decryptRunLog(blob, runnerKey) {
  if (!blob || blob.format !== RUN_LOG_FORMAT || typeof blob.runId !== 'string') fail('run_log_unreadable');
  const text = String(runnerKey || '').trim();
  if (!isRunnerKey(text)) fail('invalid_runner_key');
  if (blob.keyId && blob.keyId !== await runnerKeyId(text)) fail('wrong_runner_key');
  const key = await logKey(text, blob.runId);
  let plain;
  try {
    plain = await subtle().decrypt({ name: 'AES-GCM', iv: fromB64url(blob.iv), additionalData: te.encode(`${RUN_LOG_FORMAT}|${blob.runId}`) },
      key, fromB64url(blob.ciphertext));
  } catch { fail('wrong_runner_key'); }
  const parsed = JSON.parse(td.decode(plain));
  if (parsed?.runId !== blob.runId || !Array.isArray(parsed.lines)) fail('run_log_unreadable');
  return parsed.lines.map(String);
}

/** Shape check used by the relay: exact keys, bounded sizes, no plaintext can ride along. */
export function validRunLog(blob) {
  return Boolean(blob && typeof blob === 'object' && !Array.isArray(blob)
    && Object.keys(blob).sort().join(',') === 'ciphertext,format,iv,keyId,runId'
    && blob.format === RUN_LOG_FORMAT && /^[A-Za-z0-9_-]{8,128}$/.test(blob.runId) && /^pbk-[a-f0-9]{16}$/.test(blob.keyId)
    && /^[A-Za-z0-9_-]{16}$/.test(blob.iv) && typeof blob.ciphertext === 'string' && /^[A-Za-z0-9_-]+$/.test(blob.ciphertext)
    && blob.ciphertext.length <= MAX_LOG_CIPHERTEXT);
}

/** The statement shown with a new key (updated 2026-12-26: master key also unlocks all .pbenc capsules & objects). */
export const RUNNER_KEY_STATEMENT = 'This is your StandbyAccount.com Runner Master Key — NEVER LOSE IT. '
  + 'It decrypts your private run logs, manifests, AND acts as your universal master recovery key to unencrypt all of your .pbenc capsules and stored objects. '
  + 'StandbyAccount.com does not keep a copy and cannot recover it.';
