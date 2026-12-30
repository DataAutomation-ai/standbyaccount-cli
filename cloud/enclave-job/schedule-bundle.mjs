/**
 * Scheduled copies (docs/SCHEDULER-PLAN.md): the customer's lasting Supabase sign-ins, kept between runs.
 *
 * The bundle { refresh tokens per side, runner key, the customer's choices } is made ONLY inside an attested copier:
 * sealed with a fresh AES-256-GCM key, and that key is wrapped by Cloud KMS pb-schedule/customer-bundle-kek, which
 * only published copier images can use (no PortaBase service account can encrypt or decrypt with it). PortaBase's
 * servers store and delete ciphertext only. Each run writes a NEW object (create-only); the control plane points the
 * next run at it. The schedule id and both project refs are bound in as additional authenticated data, so a bundle
 * cannot be moved to another schedule or other projects.
 *
 * Error codes never contain values.
 */
import { validateAwsS3Credentials } from '../runner/storage-oauth.mjs';
import { b2CapsuleVault, r2CapsuleVault } from './capsule-job.mjs';
import { checkSavedSelfHost } from '../runner/selfhost/provision.mjs';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { parseSelection } from '../../src/lib/copy-selection.js';
import { isRunnerKey } from '../../src/lib/runner-key.js';
import { CAPSULE_PASSPHRASE_MIN_LENGTH } from '../../utility/capsule-kdf.mjs';

/**
 * Version 1: sign-ins and choices, a direct copy. Version 2 (owner 2026-11-27, scheduled capsules): the same plus `capsule`
 * { route: 'vault-to-supabase', vault, password }, so a scheduled run is strategy D. A copier that does not know a version REFUSES
 * the bundle (it never opens one and runs it as something else); a v1 bundle stays a direct copy.
 */
export const BUNDLE_VERSION = 2;
const DIRECT_BUNDLE_VERSION = 1;
export const BUNDLE_VERSIONS = Object.freeze([1, 2]);
export const SCHEDULED_CAPSULE_ROUTE = 'vault-to-supabase';
/** Both capsule schedules: capsule then destination, and capsule only (no destination project at all). */
export const SCHEDULED_CAPSULE_ROUTES = Object.freeze([SCHEDULED_CAPSULE_ROUTE, 'vault-only']);
export const SCHEDULED_CAPSULE_STORAGE = Object.freeze(['standby-s3', 'dropbox', 'google-drive', 's3', 'r2', 'b2']);
const fail = code => { throw Object.assign(new Error(code), { code }); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const onlyKeys = (value, keys, code) => { if (Object.keys(value).some(k => !keys.includes(k))) fail(code); };

export const SCHEDULE_ID_RE = /^sc-[a-z0-9]{8,40}$/;
const REF_RE = /^[a-z0-9]{20}$/;
const BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const GCP_KMS_RE = /^projects\/[a-z0-9-]+\/locations\/[a-z0-9-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+$/;
const AWS_KMS_ARN_RE = /^arn:aws:kms:[a-z]{2}-[a-z]+-\d:\d{12}:(?:key\/[a-f0-9-]{36}|alias\/[A-Za-z0-9/_-]{1,128})$/;
export const isSupportedBundleKmsKey = kmsKey => GCP_KMS_RE.test(kmsKey || '') || AWS_KMS_ARN_RE.test(kmsKey || '');
/** schedules/<32 hex: account hash>/<schedule id>/<job id>.bundle */
export const BUNDLE_OBJECT_RE = /^schedules\/[0-9a-f]{32}\/(sc-[a-z0-9]{8,40})\/(cp-[a-z0-9]{8,40})\.bundle$/;
const TOKEN_RE = /^[A-Za-z0-9._~+/=-]{8,4096}$/;
/** Same rule as PAT_RE in sealed-copy.mjs (kept here to avoid an import cycle). */
const PAT_RE = /^sbp_[A-Za-z0-9_]{16,200}$/;

/**
 * The job secret's schedule option (from the control plane, not secret): where to read the last bundle (scheduled
 * runs) and where to write the new one. The new object must be named for this very job.
 */
export function parseScheduleOption(value, jobId, { scheduled }) {
  if (!isObject(value)) fail('invalid_options');
  onlyKeys(value, ['scheduleId', 'bucket', 'kmsKey', 'readObject', 'writeObject'], 'invalid_options');
  const { scheduleId, bucket, kmsKey, readObject, writeObject } = value;
  if (!SCHEDULE_ID_RE.test(scheduleId || '') || !BUCKET_RE.test(bucket || '') || !isSupportedBundleKmsKey(kmsKey)) fail('invalid_options');
  const write = BUNDLE_OBJECT_RE.exec(writeObject || '');
  if (!write || write[1] !== scheduleId || write[2] !== jobId) fail('invalid_options');
  let read = null;
  if (scheduled) {
    read = BUNDLE_OBJECT_RE.exec(readObject || '');
    if (!read || read[1] !== scheduleId || readObject === writeObject || !writeObject.startsWith(readObject.slice(0, readObject.lastIndexOf('/') + 1))) fail('invalid_options');
  } else if (readObject !== undefined) fail('invalid_options');
  return { scheduleId, bucket, kmsKey, readObject: scheduled ? readObject : null, writeObject };
}

/** `version` defaults to the direct-copy bundle (1); callers that handle a capsule bundle pass the version they read or write. */
export const bundleAad = ({ scheduleId, refs }, version = DIRECT_BUNDLE_VERSION) => `pb-schedule:v${version}:${scheduleId}:${refs.source}>${refs.target}`;

/** The version a sealed bundle claims (its outer envelope; the real check is the authenticated one). */
export function peekBundleVersion(text) {
  let env;
  try { env = JSON.parse(text); } catch { fail('schedule_bundle_corrupt'); }
  if (!isObject(env)) fail('schedule_bundle_corrupt');
  return BUNDLE_VERSIONS.includes(env.v) ? env.v : fail('schedule_bundle_version_unsupported');
}

const DBX_REFRESH_RE = /^[A-Za-z0-9_-]{16,512}$/;
/** Google refresh tokens look like 1//0g... (digits, letters, _ - and a slash). */
const GOOGLE_REFRESH_RE = /^[A-Za-z0-9._~+/=-]{16,1024}$/;
/**
 * The capsule part of a v2 bundle, strictly checked. Only credentials that can be renewed without the customer: a Dropbox refresh
 * token (refreshed inside the copier with the app secret it holds) or a long-lived Amazon S3 key pair. No temporary S3 keys, no role.
 */
export function parseCapsuleContent(c) {
  if (!isObject(c)) fail('schedule_bundle_invalid');
  onlyKeys(c, ['route', 'vault', 'password'], 'schedule_bundle_invalid');
  if (!SCHEDULED_CAPSULE_ROUTES.includes(c.route)) fail('schedule_bundle_invalid');
  if (typeof c.password !== 'string' || c.password.length < CAPSULE_PASSPHRASE_MIN_LENGTH || c.password.length > 1024) fail('schedule_bundle_invalid');
  const v = c.vault;
  if (!isObject(v) || !SCHEDULED_CAPSULE_STORAGE.includes(v.provider)) fail('schedule_bundle_invalid');
  if (v.provider === 'standby-s3') {
    onlyKeys(v, ['provider'], 'schedule_bundle_invalid');
    return { route: c.route, password: c.password, vault: { provider: 'standby-s3' } };
  }
  if (v.provider === 'dropbox') {
    onlyKeys(v, ['provider', 'refreshToken'], 'schedule_bundle_invalid');
    if (!DBX_REFRESH_RE.test(v.refreshToken || '')) fail('schedule_bundle_invalid');
    return { route: c.route, password: c.password, vault: { provider: 'dropbox', refreshToken: v.refreshToken } };
  }
  if (v.provider === 'google-drive') {
    onlyKeys(v, ['provider', 'refreshToken'], 'schedule_bundle_invalid');
    if (!GOOGLE_REFRESH_RE.test(v.refreshToken || '')) fail('schedule_bundle_invalid');
    return { route: c.route, password: c.password, vault: { provider: 'google-drive', refreshToken: v.refreshToken } };
  }
  if (v.provider === 'r2') {
    // R2 keys do not expire: kept as given, no refresh. Exactly five fields; no token mode, no endpoint, no prefix.
    onlyKeys(v, ['provider', 'accountId', 'bucket', 'accessKeyId', 'secretAccessKey'], 'schedule_bundle_invalid');
    let r2; try { r2 = r2CapsuleVault(v); } catch { fail('schedule_bundle_invalid'); }
    return { route: c.route, password: c.password, vault: { provider: 'r2', accountId: r2.accountId, bucket: r2.bucket, accessKeyId: r2.accessKeyId, secretAccessKey: r2.secretAccessKey } };
  }
  if (v.provider === 'b2') {
    onlyKeys(v, ['provider', 'region', 'bucket', 'accessKeyId', 'secretAccessKey'], 'schedule_bundle_invalid');
    try { b2CapsuleVault(v); } catch { fail('schedule_bundle_invalid'); }
    return { route: c.route, password: c.password, vault: { ...v } };
  }
  onlyKeys(v, ['provider', 'authMode', 'bucket', 'region', 'prefix', 'accessKeyId', 'secretAccessKey'], 'schedule_bundle_invalid');
  let checked;
  try { checked = validateAwsS3Credentials(v); } catch { fail('schedule_bundle_invalid'); }
  if (checked.authMode !== 'keys') fail('schedule_bundle_invalid');
  return { route: c.route, password: c.password, vault: checked };
}

/** What a bundle holds, strictly checked against the schedule and projects this copier was given. */
export function parseBundleContent(content, { scheduleId, refs }) {
  if (!isObject(content)) fail('schedule_bundle_invalid');
  onlyKeys(content, ['v', 'scheduleId', 'refs', 'signIn', 'runnerKey', 'onlyChanged', 'selection', 'capsule'], 'schedule_bundle_invalid');
  if (!BUNDLE_VERSIONS.includes(content.v) || content.scheduleId !== scheduleId) fail('schedule_bundle_invalid');
  // v1 is a direct copy and holds no capsule; v2 is a scheduled capsule and must hold one (never silently direct).
  if ((content.v === 2) !== (content.capsule !== undefined)) fail('schedule_bundle_invalid');
  if (!isObject(content.refs) || content.refs.source !== refs.source || content.refs.target !== refs.target) fail('schedule_bundle_invalid');
  const s = content.signIn;
  // Each side: a refresh token (sign-in) or a Personal Access Token (docs/FULL-PROJECT-COPY-PLAN.md).
  const side = v => isObject(v) && Object.keys(v).length === 1 && (TOKEN_RE.test(v.refreshToken || '') ? { refreshToken: v.refreshToken }
    : PAT_RE.test(v.pat || '') ? { pat: v.pat } : null);
  if (!isObject(s) || !side(s.source)) fail('schedule_bundle_invalid');
  const sameAs = isObject(s.target) && s.target.sameAs === 'source' && Object.keys(s.target).length === 1;
  // A sync to the customer's own server keeps that server's login instead of a Supabase sign-in.
  const selfHost = isObject(s.target) && Object.keys(s.target).length === 1 && s.target.selfHost !== undefined ? checkSavedSelfHost(s.target.selfHost) : null;
  const capsule = content.v === 2 ? parseCapsuleContent(content.capsule) : null;
  // Capsule only keeps no destination sign-in and names no destination; every other schedule needs both.
  const sourceOnly = capsule?.route === 'vault-only';
  if (sourceOnly ? s.target !== null || refs.target !== null : refs.target === null || (!sameAs && !selfHost && !side(s.target))) fail('schedule_bundle_invalid');
  if (!isRunnerKey(content.runnerKey) || typeof content.onlyChanged !== 'boolean') fail('schedule_bundle_invalid');
  let selection;
  try { selection = parseSelection(content.selection ?? undefined); } catch { fail('schedule_bundle_invalid'); }
  return {
    version: content.v, capsule,
    signIn: { source: side(s.source), target: sourceOnly ? null : selfHost ? { selfHost } : sameAs ? { sameAs: 'source' } : side(s.target) },
    runnerKey: content.runnerKey, onlyChanged: content.onlyChanged, selection, rawSelection: content.selection ?? null,
  };
}

/** Sealed bundle text. `wrapKey(dek, aad)` or `generateKey(aad)` asks KMS; the plain key never leaves this process. */
export async function sealBundle(content, { kmsKey, aad }, { wrapKey, generateKey } = {}) {
  if (!BUNDLE_VERSIONS.includes(content?.v)) fail('schedule_bundle_invalid');
  let dek = null;
  let wrappedKey = null;
  try {
    if (typeof generateKey === 'function') {
      const generated = await generateKey(aad);
      dek = generated?.dek;
      wrappedKey = generated?.wrappedKey;
      if (!(dek instanceof Uint8Array) || dek.length !== 32 || typeof wrappedKey !== 'string' || !wrappedKey) fail('schedule_kms_failed');
    } else {
      dek = randomBytes(32);
      wrappedKey = await wrapKey(dek, aad);
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(Buffer.from(aad));
    const ciphertext = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(content))), cipher.final()]);
    return JSON.stringify({ v: content.v, kmsKey, wrappedKey,
      iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') });
  } finally { dek?.fill?.(0); }
}

/** Open a sealed bundle. `unwrapKey(wrappedKey, aad)` asks KMS (only an attested, published copier may). */
export async function openBundle(text, { kmsKey, aad, version = DIRECT_BUNDLE_VERSION }, { unwrapKey }) {
  let env;
  try { env = JSON.parse(text); } catch { fail('schedule_bundle_corrupt'); }
  if (!BUNDLE_VERSIONS.includes(version) || !isObject(env) || env.v !== version || env.kmsKey !== kmsKey || typeof env.wrappedKey !== 'string'
    || typeof env.iv !== 'string' || typeof env.tag !== 'string' || typeof env.ciphertext !== 'string') fail('schedule_bundle_corrupt');
  const dek = await unwrapKey(env.wrappedKey, aad);
  try {
    const decipher = createDecipheriv('aes-256-gcm', dek, Buffer.from(env.iv, 'base64'));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
    let plain;
    try { plain = Buffer.concat([decipher.update(Buffer.from(env.ciphertext, 'base64')), decipher.final()]); } catch { fail('schedule_bundle_corrupt'); }
    try { return JSON.parse(plain.toString('utf8')); } catch { fail('schedule_bundle_corrupt'); }
  } finally { dek.fill(0); }
}

const kmsCall = async ({ kmsKey, token, fetchImpl }, verb, body) => {
  const response = await fetchImpl(`https://cloudkms.googleapis.com/v1/${kmsKey}:${verb}`, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30_000),
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (!response.ok) fail('schedule_kms_failed');
  return response.json();
};

export const kmsBundleWrapper = opts => async (dek, aad) => {
  const data = await kmsCall(opts, 'encrypt', { plaintext: dek.toString('base64'), additionalAuthenticatedData: Buffer.from(aad).toString('base64') });
  return typeof data?.ciphertext === 'string' ? data.ciphertext : fail('schedule_kms_failed');
};

export const kmsBundleUnwrapper = opts => async (wrappedKey, aad) => {
  const data = await kmsCall(opts, 'decrypt', { ciphertext: wrappedKey, additionalAuthenticatedData: Buffer.from(aad).toString('base64') });
  const dek = typeof data?.plaintext === 'string' ? Buffer.from(data.plaintext, 'base64') : null;
  return dek?.length === 32 ? dek : fail('schedule_kms_failed');
};

export async function readBundleObject({ bucket, object }, { token, fetchImpl }) {
  const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}/o/${encodeURIComponent(object)}?alt=media`;
  const response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(60_000), headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 404) fail('schedule_bundle_missing');
  if (!response.ok) fail('schedule_bundle_unreadable');
  const text = await response.text();
  return text.length <= 64 * 1024 ? text : fail('schedule_bundle_corrupt');
}

/** Create-only: an existing bundle is never replaced. */
export async function writeBundleObject(text, { bucket, object }, { token, fetchImpl }) {
  const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(bucket)}/o?uploadType=media&ifGenerationMatch=0&name=${encodeURIComponent(object)}`;
  const response = await fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(60_000),
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: text });
  if (!response.ok) fail('schedule_bundle_write_failed');
}
