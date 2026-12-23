/**
 * Credential redaction guard for the fan-out copy. Every connection or tool
 * error, private log line, thrown message and bench output passes through
 * redact() before it can be printed or written.
 *
 * Strips:
 *  - passwords in connection URLs (scheme://user:PASSWORD@host)
 *  - PGPASSWORD=… / password=… (libpq conninfo) / "PGPASSWORD":"…"
 *  - bearer tokens, JWTs (eyJ…), sb_secret_…, sbp_… keys
 *  - the literal values of secret-looking environment variables, including
 *    the decoded and encoded password parts of URL-valued ones
 */

const SECRET_ENV = /(PASSWORD|PASSWD|SECRET|TOKEN|KEY|PASSPHRASE|DB_URL|DATABASE_URL|CONNECTION|DSN|CREDENTIAL)/i;
const MIN_SECRET_LENGTH = 6;
export const REDACTED = '[REDACTED]';

const PATTERNS = [
  // scheme://user:password@host → keep scheme and user, drop the password.
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^\s:/?#@]*):([^\s@/]*)@/gi, `$1$2:${REDACTED}@`],
  [/\b(PGPASSWORD\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, `$1${REDACTED}`],
  [/("PGPASSWORD"\s*:\s*)"(?:[^"\\]|\\.)*"/gi, `$1"${REDACTED}"`],
  [/\b(password\s*=\s*)('(?:[^'\\]|\\.)*'|\S+)/gi, `$1${REDACTED}`],
  [/\b(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, `$1${REDACTED}`],
  [/\b(apikey["']?\s*[:=]\s*["']?)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTED}`],
  [/\beyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){0,2}/g, REDACTED],
  [/\bsb_secret_[A-Za-z0-9_-]+/g, REDACTED],
  [/\bsbp_[A-Za-z0-9_-]+/g, REDACTED],
];

const escapeRe = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Literal secret values worth hiding, taken from secret-looking env names. */
export function secretValuesFromEnv(env = process.env) {
  const values = new Set();
  for (const [name, value] of Object.entries(env || {})) {
    if (typeof value !== 'string' || !SECRET_ENV.test(name)) continue;
    values.add(value);
    // A URL-valued secret also hides its password, raw and percent-decoded.
    try {
      const url = new URL(value);
      if (url.password) {
        values.add(url.password);
        try { values.add(decodeURIComponent(url.password)); } catch { /* malformed escape: raw form is enough */ }
      }
    } catch { /* not a URL */ }
  }
  // Very short values would shred ordinary text; the URL pattern still covers short passwords.
  return [...values].filter(value => value.length >= MIN_SECRET_LENGTH).sort((a, b) => b.length - a.length);
}

export function createRedactor({ env = process.env, secrets = [] } = {}) {
  const literals = [...new Set([...secretValuesFromEnv(env), ...secrets.filter(s => typeof s === 'string' && s.length >= 4)])]
    .sort((a, b) => b.length - a.length);
  const literalRe = literals.length ? new RegExp(literals.map(escapeRe).join('|'), 'g') : null;
  const redact = value => {
    let text = typeof value === 'string' ? value : String(value ?? '');
    // Literal values first: a URL-shaped secret must vanish as a whole.
    if (literalRe) text = text.replace(literalRe, REDACTED);
    for (const [re, replacement] of PATTERNS) text = text.replace(re, replacement);
    return text;
  };
  /** Deep copy with every string redacted (keys included). */
  const redactValue = value => {
    if (typeof value === 'string') return redact(value);
    if (Array.isArray(value)) return value.map(redactValue);
    if (value && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, inner]) => [redact(key), redactValue(inner)]));
    }
    return value;
  };
  /**
   * A safe stand-in for any error: redacted message, bounded code, no cause,
   * no extra properties (spawn errors carry argv/env-derived fields).
   */
  const redactError = error => {
    const code = typeof error?.code === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(error.code) ? error.code : 'redacted_error';
    const safe = new Error(redact(error?.message ?? error));
    safe.code = code;
    safe.stack = redact(safe.stack);
    return safe;
  };
  return Object.freeze({ redact, redactValue, redactError });
}

/** Default guard over the current process environment. */
export const defaultRedactor = () => createRedactor({ env: process.env });
