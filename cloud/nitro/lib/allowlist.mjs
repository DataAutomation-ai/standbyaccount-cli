/**
 * Egress allowlist for the Nitro parent tunnel.
 *
 * The enclave has no network of its own; every byte leaves through the
 * parent's tunnel server, which dials only what this checker allows.
 * Exact hosts come from the job manifest the launcher built (callback and
 * relay origins, KMS endpoint). Suffix rules cover the Supabase and vault
 * endpoints a copy job legitimately needs. Anything else is refused:
 * IP literals, localhost/metadata names, and ports outside the copy set.
 * This is the condition AWS was asked to close in the 2026-12-17 review
 * ("allowlist egress to Supabase/vault/callback") -- on Nitro it is the
 * only egress path, so it cannot be bypassed from inside the enclave.
 */

const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ALLOWED_PORTS = new Set([443, 5432, 6543]);

const suffixRules = region => [
  host => host.endsWith('.supabase.co'),
  host => host.endsWith('.pooler.supabase.com'),
  host => host === 'api.supabase.com',
  host => region !== '' && host === `kms.${region}.amazonaws.com`,
  host => region !== '' && host === `sts.${region}.amazonaws.com`,
  host => region !== '' && (host === `s3.${region}.amazonaws.com` || host.endsWith(`.s3.${region}.amazonaws.com`)),
  host => host === 's3.amazonaws.com' || host.endsWith('.s3.amazonaws.com'),
  host => host.endsWith('.r2.cloudflarestorage.com'),
  host => host === 'api.dropboxapi.com' || host === 'content.dropboxapi.com' || host === 'notify.dropboxapi.com',
  host => host === 'oauth2.googleapis.com' || host === 'www.googleapis.com' || host === 'storage.googleapis.com',
];

const isIpLiteral = host => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':');

/**
 * Build an `isAllowed(host, port)` checker.
 * `exactHosts` are taken from the launcher's job manifest (callback origin,
 * handoff relay origin, and any job-specific endpoints already validated by
 * the control plane). `region` is the AWS region the job runs in, used for
 * KMS/STS/S3 regional endpoints.
 */
export function createAllowlist({ exactHosts = [], region = '' } = {}) {
  const exact = new Set();
  for (const value of exactHosts) {
    const host = String(value || '').trim().toLowerCase();
    if (host) exact.add(host);
  }
  const rules = suffixRules(String(region || '').trim().toLowerCase());
  return function isAllowed(host, port) {
    if (!Number.isSafeInteger(port) || !ALLOWED_PORTS.has(port)) return false;
    if (typeof host !== 'string') return false;
    const normalized = host.trim().toLowerCase().replace(/\.$/, '');
    if (!HOST_RE.test(normalized) || isIpLiteral(normalized)) return false;
    if (normalized === 'localhost' || normalized.endsWith('.localhost') || normalized.endsWith('.internal')) return false;
    if (exact.has(normalized)) return true;
    return rules.some(rule => rule(normalized));
  };
}

/** Hostnames out of validated https/postgres URLs, for the manifest allowlist. */
export function hostsFromUrls(urls = []) {
  const hosts = [];
  for (const value of urls) {
    try {
      const url = new URL(String(value));
      if (url.hostname) hosts.push(url.hostname.toLowerCase());
    } catch { /* invalid URLs are refused elsewhere; never widen the list here */ }
  }
  return [...new Set(hosts)];
}
