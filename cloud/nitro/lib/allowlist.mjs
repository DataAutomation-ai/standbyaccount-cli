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

import { SELF_HOST_PROVIDERS } from '../../../src/lib/self-host.js';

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
  host => /^s3\.[a-z]{2}-[a-z]{2,12}-\d{3}\.backblazeb2\.com$/.test(host),
  host => host === 'api.dropboxapi.com' || host === 'content.dropboxapi.com' || host === 'notify.dropboxapi.com',
  host => host === 'oauth2.googleapis.com' || host === 'www.googleapis.com' || host === 'storage.googleapis.com',
];

// Creating the customer's own server (cloud/runner/selfhost): the three cloud APIs, and SSH to the address they answer with.
const EC2_REGIONS = new Set(SELF_HOST_PROVIDERS.aws.regions);
const isCloudApi = host => host === 'api.hetzner.cloud' || host === 'api.digitalocean.com' || EC2_REGIONS.has(/^ec2(?:-instance-connect)?\.([a-z]{2}-[a-z]+-\d)\.amazonaws\.com$/.exec(host)?.[1]);

/** A public IPv4 address: never private, loopback, link-local (cloud metadata), carrier-grade, multicast or reserved. */
export function isPublicIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m || m.slice(1).some(p => Number(p) > 255 || String(Number(p)) !== p)) return false;
  const [a, b, c] = m.slice(1).map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
}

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
    if (typeof host !== 'string') return false;
    if (port === 22) return isPublicIpv4(host); // the customer's new server: SSH only, by address only
    if (!Number.isSafeInteger(port) || !ALLOWED_PORTS.has(port)) return false;
    const normalized = host.trim().toLowerCase().replace(/\.$/, '');
    if (!HOST_RE.test(normalized) || isIpLiteral(normalized)) return false;
    if (normalized === 'localhost' || normalized.endsWith('.localhost') || normalized.endsWith('.internal')) return false;
    if (exact.has(normalized)) return true;
    return rules.some(rule => rule(normalized)) || (port === 443 && isCloudApi(normalized));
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
