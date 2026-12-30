/**
 * Storage side of the MD5 fan-out copy. Blind: objects are opaque bytes
 * keyed by `bucket/name`; md5 of that path picks the copier, md5 of the
 * bytes is what verification and Savings mode compare.
 *
 * The source client only lists and downloads; it has no write method, so the
 * source project cannot be modified through this module.
 */
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { objectFileName } from './fanout-archive.mjs';
import { DEFAULT_COPIERS, DEFAULT_MAX_ATTEMPTS, fanOut, hexAssignment, md5Hex } from './md5-fanout.mjs';
import { peekBody, supabaseAuthFailure, supabaseAuthHeaders, validateElevatedKey } from '../../utility/supabase-keys.mjs';
import { isTunnelHost } from './selfhost/tunnel-host.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };
const STREAM_UPLOAD_BYTES = 32 * 1024 * 1024;
const LIST_PAGE = 1000;

export const objectPath = object => `${object.bucket}/${object.name}`;
/** Opaque id for locker keys and manifests; does not reveal the path. */
export const objectId = (bucket, name) => createHash('sha256').update(`portabase-object\0${bucket}\0${name}`).digest('hex').slice(0, 32);

function baseUrl(url) {
  let parsed;
  try { parsed = new URL(url); } catch { fail('invalid_storage_url'); }
  if (parsed.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(parsed.hostname) && !isTunnelHost(parsed.hostname)) fail('invalid_storage_url');
  return parsed.origin;
}

const encodePath = name => name.split('/').map(encodeURIComponent).join('/');

/** Storage auth failures: retrying cannot fix them, and they must fail the copy with a clear reason. */
export const STORAGE_AUTH_CODES = Object.freeze(['storage_auth', 'storage_auth_legacy_keys_disabled', 'storage_key_wrong_type']);
export const isStorageAuthError = error => STORAGE_AUTH_CODES.includes(error?.code);

/**
 * The only Storage failure reasons that reach the sealed summary (`result fail (<reason>)`).
 * Fixed identifiers: never the error text, a URL, a key, a bucket or an object name.
 */
export const STORAGE_REASONS = Object.freeze(['storage_auth', 'storage_not_found', 'storage_network', 'storage_quota', 'storage_unknown']);
const NETWORK_ERRNOS = new Set(['ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN',
  'ENETUNREACH', 'EHOSTUNREACH', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ABORT_ERR']);

/** Map any Storage-phase error to one of STORAGE_REASONS. Reads only `code` / `cause.code`, never the message. */
export function storageReason(error) {
  const codes = [error?.code, error?.cause?.code].filter(code => typeof code === 'string');
  for (const code of codes) {
    if (STORAGE_REASONS.includes(code)) return code;
    if (STORAGE_AUTH_CODES.includes(code) || code === 'storage_credentials_required') return 'storage_auth';
    const http = /^storage_http_([0-9]{3})$/.exec(code);
    if (http) {
      const status = Number(http[1]);
      if (status === 401 || status === 403) return 'storage_auth';
      if (status === 404) return 'storage_not_found';
      if (status === 402 || status === 413 || status === 507) return 'storage_quota';
      if (status === 408 || status === 429 || status >= 500) return 'storage_network';
      return 'storage_unknown';
    }
    if (code === 'storage_network_error' || NETWORK_ERRNOS.has(code)) return 'storage_network';
    if (code === 'ENOSPC' || code === 'EDQUOT') return 'storage_quota';
  }
  return 'storage_unknown';
}

// Failure diagnostics: which step, which side, what status, how busy. Fixed words and numbers only: never a URL, name or key.
let inFlight = 0;
const stepOf = (method, path) => {
  const m = String(method || 'GET').toUpperCase();
  if (path.startsWith('/object/list/')) return 'list_objects';
  if (path.startsWith('/object/authenticated/')) return 'download';
  if (path.startsWith('/object/')) return m === 'DELETE' ? 'delete_objects' : 'upload';
  if (path.startsWith('/bucket/')) return m === 'DELETE' ? 'delete_bucket' : 'update_bucket';
  if (path === '/bucket') return m === 'POST' ? 'create_bucket' : 'list_buckets';
  return 'other';
};
/** The safe subset of a Storage failure, for the sealed run log. null when the error carries none. */
export function storageDiag(error) {
  if (!error || typeof error.storageStep !== 'string') return null;
  const n = v => (Number.isInteger(v) && v >= 0 ? v : null);
  return { step: error.storageStep, side: error.storageSide === 'source' ? 'source' : 'destination', status: n(error.storageStatus),
    retryAfterMs: n(error.retryAfterMs), attempts: n(error.attempts), requestsInFlight: n(error.inFlight) };
}

function client({ url, key, fetchImpl = globalThis.fetch, side = 'destination' }) {
  if (!url || !key) fail('storage_credentials_required');
  // A publishable / anon key can never list or write Storage: refuse before any request.
  if (!validateElevatedKey(key).ok) fail('storage_key_wrong_type');
  const origin = baseUrl(url);
  return async (path, options = {}) => {
    let response;
    try {
      inFlight++;
      try {
        response = await fetchImpl(`${origin}/storage/v1${path}`, {
          ...options, redirect: 'error',
          // sb_secret_: apikey only; legacy JWT: apikey + Bearer (see utility/supabase-keys.mjs).
          headers: supabaseAuthHeaders(key, options.headers || {}),
        });
      } finally { inFlight--; }
    } catch {
      // Fetch failures can embed the URL, headers (the key) or a cause chain: keep none of it.
      fail('storage_network_error');
    }
    if (!response.ok) {
      // Response bodies can echo object names or keys: only a regex test for the
      // "Legacy API keys are disabled" notice is run on it; the text is dropped.
      const auth = response.status === 401 || response.status === 403
        ? supabaseAuthFailure(response.status, await peekBody(response))
        : (await response.body?.cancel?.().catch(() => {}), null);
      if (auth === 'legacy_keys_disabled') fail('storage_auth_legacy_keys_disabled');
      if (auth) fail('storage_auth');
      const failure = Object.assign(new Error(`storage_http_${response.status}`), { code: `storage_http_${response.status}`,
        storageStep: stepOf(options.method, path), storageSide: side, storageStatus: response.status, inFlight });
      const wait = retryAfterMs(response.headers?.get?.('retry-after'));
      if (wait !== null) failure.retryAfterMs = wait;
      throw failure;
    }
    return response;
  };
}

/** Deep-compare destination re-reads in flight at once. */
export const DIGEST_CONCURRENCY = 8;

/** Listing requests in flight at once, per Storage client (all buckets and folders share it). */
export const LIST_CONCURRENCY = 6;

/** Run async tasks with at most `max` at once; excess callers queue FIFO. */
export function makeLimit(max) {
  let active = 0;
  const waiting = [];
  const release = () => { active--; waiting.shift()?.(); };
  return async task => {
    if (active >= max) await new Promise(resolve => waiting.push(resolve));
    active++;
    try { return await task(); } finally { release(); }
  };
}

/** Run `fn` over `items` concurrently; results keep the order of `items`. */
export const mapOrdered = (items, fn) => Promise.all(items.map(fn));

// Folders and buckets are walked concurrently (bounded by `limit`); the pages of ONE folder stay sequential
// (offset paging). Results are flattened in the same depth-first order as a sequential walk.
async function listAll(rawCall, bucketId, prefix = '', limit = makeLimit(LIST_CONCURRENCY)) {
  // Every page is retried on its own (a 429 mid-listing must not restart the whole bucket).
  const call = (...args) => limit(() => withRetry(() => rawCall(...args)));
  const parts = []; // objects, and promises of a sub-folder's objects, in listing order
  for (let offset = 0; ; offset += LIST_PAGE) {
    const response = await call(`/object/list/${encodeURIComponent(bucketId)}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefix, limit: LIST_PAGE, offset, sortBy: { column: 'name', order: 'asc' } }),
    });
    const page = await response.json();
    for (const item of page) {
      const name = prefix ? `${prefix}/${item.name}` : item.name;
      if (item.id === null || item.metadata === null) {
        const child = listAll(rawCall, bucketId, name, limit);
        child.catch(() => {}); // surfaced when awaited below; no unhandled rejection meanwhile
        parts.push(child);
      } else parts.push({ bucket: bucketId, name, size: Number(item.metadata?.size ?? 0),
        mimetype: item.metadata?.mimetype || null, eTag: item.metadata?.eTag || null,
        updatedAt: item.updated_at || item.metadata?.lastModified || null,
        // Kept apart (updatedAt above is unchanged) so the date rule of planStorageSync can use every time the API gives.
        createdAt: item.created_at || null, lastModified: item.metadata?.lastModified || null });
    }
    if (page.length < LIST_PAGE) break;
  }
  const objects = [];
  for (const part of parts) { if (part instanceof Promise) objects.push(...await part); else objects.push(part); }
  return objects;
}

/** Read-only Supabase Storage client for the source project. */
export function createStorageReader(options) {
  const call = client({ ...options, side: 'source' });
  const limit = makeLimit(LIST_CONCURRENCY);
  return Object.freeze({
    async listBuckets() {
      const rows = await (await call('/bucket')).json();
      return rows.map(b => ({ id: b.id, name: b.name, public: b.public === true,
        file_size_limit: b.file_size_limit ?? null, allowed_mime_types: b.allowed_mime_types ?? null }));
    },
    listObjects: bucketId => listAll(call, bucketId, '', limit),
    async download(object, toPath) {
      const response = await call(`/object/authenticated/${encodeURIComponent(object.bucket)}/${encodePath(object.name)}`);
      const hash = createHash('md5');
      let size = 0;
      const tap = new Transform({ transform(block, _enc, done) { hash.update(block); size += block.length; done(null, block); } });
      await pipeline(Readable.fromWeb(response.body), tap, createWriteStream(toPath, { flags: 'w', mode: 0o600 }));
      return { size, md5: hash.digest('hex') };
    },
  });
}

/** Destination Supabase Storage client: create buckets, upload, list. */
export function createStorageWriter(options) {
  const call = client(options);
  const limit = makeLimit(LIST_CONCURRENCY);
  return Object.freeze({
    /** Read-only bucket listing (preflight: proves the key is accepted before any write). Ids only. */
    async listBuckets() {
      const rows = await (await call('/bucket')).json();
      return rows.map(b => ({ id: b.id }));
    },
    /**
     * Create-or-update: a non-blank destination may already hold the bucket
     * (Savings re-run, or an earlier copy). Then its settings are updated to
     * the source's instead of failing. Bucket rows live in the storage schema,
     * which the database restore never touches.
     */
    async ensureBucket(bucket) {
      const json = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(bucket) };
      try {
        await call('/bucket', json);
        return 'created';
      } catch (error) {
        if (!['storage_http_400', 'storage_http_409'].includes(error.code)) throw error;
      }
      const { public: isPublic, file_size_limit, allowed_mime_types } = bucket;
      await call(`/bucket/${encodeURIComponent(bucket.id)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: bucket.id, public: isPublic, file_size_limit, allowed_mime_types }) });
      return 'updated';
    },
    listObjects: bucketId => listAll(call, bucketId, '', limit),
    /** md5 of the destination object's bytes, streamed (no disk). */
    async digest(object) {
      const response = await call(`/object/authenticated/${encodeURIComponent(object.bucket)}/${encodePath(object.name)}`);
      const hash = createHash('md5');
      for await (const block of Readable.fromWeb(response.body)) hash.update(block);
      return hash.digest('hex');
    },
    /** Delete objects by name from one bucket (Storage API takes up to 1000 per call). */
    async deleteObjects(bucketId, names) {
      await call(`/object/${encodeURIComponent(bucketId)}`, { method: 'DELETE',
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefixes: names }) });
    },
    /** Delete an (already empty) bucket. */
    async deleteBucket(bucketId) {
      await call(`/bucket/${encodeURIComponent(bucketId)}`, { method: 'DELETE' });
    },
    async upload(object, source) {
      const size = Buffer.isBuffer(source) ? source.length : (await stat(source)).size;
      const body = Buffer.isBuffer(source) ? source
        : size > STREAM_UPLOAD_BYTES ? Readable.toWeb(createReadStream(source)) : await readFile(source);
      await call(`/object/${encodeURIComponent(object.bucket)}/${encodePath(object.name)}`, {
        method: 'POST', body, ...(body instanceof ReadableStream ? { duplex: 'half' } : {}),
        headers: { 'Content-Type': object.mimetype || 'application/octet-stream', 'x-upsert': 'true', 'cache-control': '3600' },
      });
    },
  });
}

/** `bucket/name` or a bare object name excludes; bucket ids exclude whole buckets. */
export function isExcludedObject(object, excludeObjects = []) {
  return excludeObjects.includes(objectPath(object)) || excludeObjects.includes(object.name);
}

/** Seconds or an HTTP date from a `Retry-After` header -> milliseconds (null when absent or unreadable). */
export function retryAfterMs(value, now = Date.now()) {
  if (value === null || value === undefined || value === '') return null;
  const text = String(value).trim();
  const ms = /^\d+(\.\d+)?$/.test(text) ? Number(text) * 1000 : Date.parse(text) - now;
  return Number.isFinite(ms) ? Math.max(0, ms) : null;
}

const RATE_LIMIT_ATTEMPTS = 8;
const RATE_LIMIT_MAX_WAIT_MS = 30_000;
const isRateLimit = error => error?.code === 'storage_http_429';

/**
 * Retry a Storage call. Ordinary failures: 4 tries, 0.5/1/2 s. Rate limiting (HTTP 429): Storage said
 * "slow down", so wait for its `Retry-After` (else 2/4/8/16/30 s) and try up to 8 times in all.
 */
export async function withRetry(fn, { attempts = 4, sleep = ms => new Promise(r => setTimeout(r, ms)), onRateLimit = null } = {}) {
  let last;
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (error) {
      last = error;
      if (isStorageAuthError(error) || error?.retriesExhausted) throw error; // a rejected key stays rejected; an inner retry that gave up is final
      const limited = isRateLimit(error);
      if (limited) { try { onRateLimit?.(); } catch { /* a meter must never break a retry */ } }
      if (i + 1 >= (limited ? Math.max(attempts, RATE_LIMIT_ATTEMPTS) : attempts)) { try { last.retriesExhausted = true; last.attempts = i + 1; } catch { /* frozen */ } throw last; }
      const wait = limited
        ? Math.min(RATE_LIMIT_MAX_WAIT_MS, Math.max(error.retryAfterMs ?? 0, 2000 * 2 ** i))
        : 500 * 2 ** i;
      await sleep(wait);
    }
  }
}

/**
 * Start of every Storage phase: one read-only list-buckets call on the source and one on the
 * destination, so a refused key fails in milliseconds (storage_auth) before any download or
 * upload. Auth errors are not retried (withRetry); an auth refusal on either side wins.
 */
export async function preflightStorage({ reader, writer, retry = {} }) {
  const sides = await Promise.allSettled([withRetry(() => reader.listBuckets(), retry), withRetry(() => writer.listBuckets(), retry)]);
  const failed = sides.filter(side => side.status === 'rejected');
  if (failed.length) throw (failed.find(side => isStorageAuthError(side.reason)) || failed[0]).reason;
}

const DELETE_BATCH = 1000;

/**
 * Delete EVERYTHING in the destination's Storage: every file in every bucket, then the buckets. Runs as part of the
 * clean, before any file or row is written. Proven afterwards by listing: a bucket that is still there fails the copy
 * (storage_clear_incomplete) instead of letting old files mix with the new copy.
 */
export async function clearStorage({ writer, retry = {} }) {
  const buckets = await withRetry(() => writer.listBuckets(), retry);
  let objects = 0;
  for (const bucket of buckets) {
    const names = (await withRetry(() => writer.listObjects(bucket.id), retry)).map(object => object.name);
    for (let i = 0; i < names.length; i += DELETE_BATCH) {
      const batch = names.slice(i, i + DELETE_BATCH);
      await withRetry(() => writer.deleteObjects(bucket.id, batch), retry);
      objects += batch.length;
    }
    await withRetry(() => writer.deleteBucket(bucket.id), retry);
  }
  const left = await withRetry(() => writer.listBuckets(), retry);
  if (left.length) {
    const error = new Error('storage_clear_incomplete');
    error.code = 'storage_clear_incomplete';
    throw error;
  }
  return { buckets: buckets.length, objects };
}

/**
 * Adaptive concurrency for the file copy (AIMD): start fairly fast, HALVE the number of files in flight when Storage says
 * "slow down" (429), then creep back up by one after a quiet stretch of successes. It settles near what the destination
 * can take, and a 429 still only costs a wait: the retry in withRetry carries on.
 */
export function createAdaptiveLimiter({ start = 12, min = 2, max = 32, now = Date.now, upAfter = 25, quietMs = 10_000, downEveryMs = 5_000, onChange = null } = {}) {
  let limit = Math.min(max, Math.max(min, start)), active = 0, good = 0, lastDown = -Infinity, backoffs = 0;
  let lowest = limit, peak = limit;
  // The last change, for the customer's screen: 'start' | 'backoff' (a 429) | 'raise' (a quiet stretch), with the numbers.
  let last = { kind: 'start', from: limit, to: limit };
  const stats = () => ({ limit, lowest, peak, backoffs, last: { ...last } });
  const changed = (kind, from) => { last = { kind, from, to: limit }; try { onChange?.(stats()); } catch { /* a listener must never stop a copy */ } };
  const waiters = [];
  const wake = () => { while (waiters.length && active < limit) { active++; waiters.shift()(); } };
  return {
    max,
    acquire() { if (active < limit) { active++; return Promise.resolve(); } return new Promise(resolve => waiters.push(resolve)); },
    release() { active--; wake(); },
    /** A 429 seen. Several at once (every file in flight sees one) count as a single back-off. */
    onRateLimit() {
      const t = now();
      if (t - lastDown < downEveryMs) return;
      lastDown = t; good = 0; backoffs++;
      const from = limit;
      limit = Math.max(min, Math.floor(limit / 2)); lowest = Math.min(lowest, limit);
      changed('backoff', from);
    },
    onSuccess() {
      good++;
      if (good >= upAfter && now() - lastDown >= quietMs && limit < max) { const from = limit; limit++; good = 0; peak = Math.max(peak, limit); wake(); changed('raise', from); }
    },
    stats,
    /** Report the starting level once, so the screen has a number before any change. */
    announce() { try { onChange?.(stats()); } catch { /* ignore */ } },
  };
}

/** Work through `items` with at most the limiter's current number in flight. */
export async function runAdaptive(items, limiter, work) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limiter.max, items.length) }, async () => {
    while (next < items.length) {
      await limiter.acquire();
      if (next >= items.length) { limiter.release(); break; }
      const item = items[next++];
      try { await work(item); } finally { limiter.release(); }
    }
  }));
}

/** Run every lane in parallel, `perLane` items at a time inside a lane. */
export async function runLanes(lanes, perLane, work) {
  await Promise.all(lanes.map(async lane => {
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(perLane, lane.length) }, async () => {
      while (next < lane.length) await work(lane[next++]);
    }));
  }));
}

/**
 * Download every included source object into storage/objects/, md5 it, and
 * write storage/index.json. With `previous` (locker manifest objects), an
 * object whose md5 is unchanged is dropped from the archive (inArchive=false).
 */
/** Included buckets and objects (sorted by path, numbered from 1) from the source listing. */
export async function listIncludedObjects({ reader, excludeBuckets = [], excludeObjects = [] }) {
  const buckets = (await withRetry(() => reader.listBuckets())).filter(bucket => !excludeBuckets.includes(bucket.id));
  const listed = (await mapOrdered(buckets, bucket => reader.listObjects(bucket.id))).flat();
  const objects = listed.filter(object => !isExcludedObject(object, excludeObjects))
    .sort((a, b) => objectPath(a) < objectPath(b) ? -1 : objectPath(a) > objectPath(b) ? 1 : 0)
    .map((object, i) => ({ id: objectId(object.bucket, object.name), bucket: object.bucket, name: object.name,
      mimetype: object.mimetype, n: i + 1, listedSize: object.size, listedEtag: object.eTag ?? null,
      listedTimes: { updatedAt: object.updatedAt ?? null, createdAt: object.createdAt ?? null, lastModified: object.lastModified ?? null } }));
  return { buckets, objects };
}

// A copy run lasts at most 90 minutes, so any change made to the source while the previous copy was running (after the
// copier read the file but before it finished writing it) falls inside this margin and is copied again; the rest allows for
// clock differences between the two projects.
export const DATE_RULE_MARGIN_MS = 3 * 60 * 60 * 1000;

// "ABC" / W/"abc" -> abc, so the same eTag compares equal however the API quoted it.
const normalEtag = value => {
  const text = String(value ?? '').trim().replace(/^W\//i, '').replace(/^"(.*)"$/, '$1').trim().toLowerCase();
  return text || null;
};
// Rule 2 trusts only the S3 multipart shape (md5 of the part md5s, then -<parts>), strong form: it is derived from content.
// A weak eTag (W/...) or any other shape may come from size and time alone, so it never proves equal content.
const multipartEtag = value => {
  const match = /^"?([0-9a-f]{32}-[0-9]{1,5})"?$/i.exec(String(value ?? '').trim());
  return match ? match[1].toLowerCase() : null;
};
const toMs = value => { const ms = value ? Date.parse(value) : NaN; return Number.isFinite(ms) ? ms : null; };

/**
 * Incremental Storage (owner decisions 2026-11-10 and 2026-12-10): compare the source listing with the destination listing
 * BEFORE any file moves. Nothing is downloaded to decide. A file already in the destination (same path, same size) is kept by:
 *   rule 1 (content): both eTags are a plain md5 (single-part upload) and equal.
 *   rule 2 (same eTag): source and destination both carry the same S3 multipart eTag (<md5 of the part md5s>-<parts>, strong
 *     form). It is derived from the content of the parts, so equal eTags mean equal content. Weak or other shapes never count.
 *   rule 3 (date): the source eTag is NOT a plain md5 and rule 2 did not apply: the source's latest change (latest of
 *     updated_at, created_at, lastModified) is more than DATE_RULE_MARGIN_MS before the destination's written time (earliest of
 *     its lastModified and updated_at). This trusts size and dates, NOT content. It is limited to files without a plain md5
 *     because those can never be proven unchanged by rule 1 and would otherwise be uploaded and billed on every run; a file
 *     with a plain md5 is always decided by its content. Any missing or unparsable time, equal or newer source: copied.
 * Kept files are skipped (not transferred, not billed); the final verify checks size and that the destination eTag still is
 * the one seen here (object.kept), since their content md5 is unknown.
 *   upload: new in the source, different size/md5, or none of the rules applies -> copied
 *   gone:   in the destination only -> deleted, so the destination still ends up an exact copy
 * Buckets the source does not have are deleted too. Excluded buckets/files are never touched on the destination.
 */
export async function planStorageSync({ writer, buckets, objects, excludeBuckets = [], excludeObjects = [], retry = {},
  skipUnchanged = true }) {
  const wantedBuckets = new Set(buckets.map(bucket => bucket.id));
  const destinationBuckets = (await withRetry(() => writer.listBuckets(), retry)).map(bucket => bucket.id)
    .filter(id => !excludeBuckets.includes(id));
  const listed = (await mapOrdered(destinationBuckets, id => withRetry(() => writer.listObjects(id), retry))).flat();
  const there = new Map(listed.map(object => [objectPath(object), object]));
  const wanted = new Set(objects.map(objectPath));
  const unchanged = [], upload = [];
  let keptByEtag = 0, keptByDate = 0;
  for (const object of objects) {
    const found = there.get(objectPath(object));
    const md5 = plainEtag(object.listedEtag);
    // skipUnchanged=false (the customer did not choose "only new or changed"): every file is uploaded again.
    if (skipUnchanged && found && found.size === object.listedSize && md5 && plainEtag(found.eTag) === md5) {
      // Known from the listings alone; the final verify still checks it like every copied file.
      object.size = object.listedSize; object.md5 = md5;
      unchanged.push(object);
    } else if (skipUnchanged && found && found.size === object.listedSize && !md5) {
      const sourceEtag = multipartEtag(object.listedEtag), destinationEtag = normalEtag(found.eTag);
      const by = sourceEtag && sourceEtag === multipartEtag(found.eTag) ? 'etag'
        : dateRuleKeeps(object.listedTimes, found) ? 'date' : null;
      if (by) {
        // Content md5 unknown: size only, no md5 (never faked); the verify compares the destination eTag instead.
        object.size = object.listedSize; delete object.md5;
        object.kept = { by, destinationEtag };
        if (by === 'etag') keptByEtag++; else keptByDate++;
        unchanged.push(object);
      } else upload.push(object);
    } else upload.push(object);
  }
  const gone = listed.filter(object => !wanted.has(objectPath(object)) && !isExcludedObject(object, excludeObjects));
  // A bucket still holding an excluded file is kept (its other files are still deleted).
  const goneBuckets = destinationBuckets.filter(id => !wantedBuckets.has(id)
    && !listed.some(object => object.bucket === id && isExcludedObject(object, excludeObjects)));
  return { unchanged, upload, gone, goneBuckets, keptByEtag, keptByDate };
}

// Rule 3: needs a readable time on both sides; the source's latest change must be older than the destination's earliest
// written time by more than the margin. Anything else (missing, unparsable, newer, equal, inside the margin) is NOT kept.
function dateRuleKeeps(source, destination) {
  const latest = [source?.updatedAt, source?.createdAt, source?.lastModified].map(toMs).filter(ms => ms !== null);
  const written = [destination?.lastModified, destination?.updatedAt].map(toMs).filter(ms => ms !== null);
  if (!latest.length || !written.length) return false;
  return Math.max(...latest) + DATE_RULE_MARGIN_MS < Math.min(...written);
}

/** Delete the files the source no longer has, then the buckets it no longer has (each must then be empty). */
export async function deleteGone({ writer, gone, goneBuckets, retry = {} }) {
  const byBucket = new Map();
  for (const object of gone) byBucket.set(object.bucket, [...(byBucket.get(object.bucket) || []), object.name]);
  for (const [bucket, names] of byBucket) {
    for (let i = 0; i < names.length; i += DELETE_BATCH) {
      const batch = names.slice(i, i + DELETE_BATCH);
      await withRetry(() => writer.deleteObjects(bucket, batch), retry);
    }
  }
  for (const id of goneBuckets) await withRetry(() => writer.deleteBucket(id), retry);
}

export async function stageStorage({ reader, storageDir, copiers = DEFAULT_COPIERS, perLane = 1,
  excludeBuckets = [], excludeObjects = [], previous = null, retry = {}, onObject }) {
  await mkdir(join(storageDir, 'objects'), { recursive: true, mode: 0o700 });
  const { buckets, objects } = await listIncludedObjects({ reader, excludeBuckets, excludeObjects });
  const lanes = fanOut(objects, copiers, object => md5Hex(objectPath(object)));
  let done = 0, bytes = 0;
  await runLanes(lanes, perLane, async object => {
    const path = join(storageDir, objectFileName(object.n));
    const { size, md5 } = await withRetry(() => reader.download(object, path), retry);
    object.size = size; object.md5 = md5;
    if (Number.isSafeInteger(size) && size > 0) bytes += size;
    const unchanged = previous?.[object.id]?.md5 === md5;
    object.file = unchanged ? null : objectFileName(object.n);
    if (unchanged) await rm(path, { force: true });
    if (onObject) try { onObject(++done, objects.length, bytes); } catch { /* progress is best effort */ }
  });
  const index = { schemaVersion: 1, buckets, objects: objects.map(({ n, ...rest }) => rest) };
  await writeFile(join(storageDir, 'index.json'), `${JSON.stringify(index)}\n`, { mode: 0o600 });
  return { index, changed: index.objects.filter(o => o.file).length, unchanged: index.objects.filter(o => !o.file).length };
}

/** Order-independent per-slot checksum over `bucket/name` + size. */
export function slotChecksums(objects, copiers = DEFAULT_COPIERS) {
  const lanes = fanOut(objects, copiers, object => md5Hex(objectPath(object)));
  return lanes.map(lane => {
    let s1 = 0n, s2 = 0n;
    for (const object of lane) {
      const h = md5Hex(`${objectPath(object)}\0${object.size}`);
      s1 = BigInt.asUintN(64, s1 + BigInt(`0x${h.slice(0, 16)}`));
      s2 = BigInt.asUintN(64, s2 + BigInt(`0x${h.slice(16)}`));
    }
    return `${lane.length}:${s1}:${s2}`;
  });
}

const plainEtag = value => {
  const match = /^"?([0-9a-f]{32})"?$/i.exec(value || '');
  return match ? match[1].toLowerCase() : null;
};

/** Expected objects in this lane that the destination lacks or holds differently. */
function laneMismatches(expected, actualByPath) {
  return expected.filter(object => {
    const found = actualByPath.get(objectPath(object));
    if (!found || found.size !== object.size) return true;
    // Kept by eTag/date (content md5 unknown): only proves nothing rewrote it since planning; never compared with md5.
    if (object.kept) return normalEtag(found.eTag) !== object.kept.destinationEtag;
    // Single-part uploads expose content md5 as the eTag; use it when present.
    const etag = plainEtag(found.eTag);
    return Boolean(etag && etag !== object.md5);
  });
}

/**
 * Create buckets, upload archived objects fanned out across copiers, then
 * verify per slot and re-upload only objects in mismatched slots. Objects not
 * in the archive (unchanged in Savings mode) are re-fetched from `fromLocker`
 * only if the destination turns out to be missing them.
 */
export async function restoreStorage({ writer, storageDir, index, copiers = DEFAULT_COPIERS, perLane = 1,
  maxAttempts = DEFAULT_MAX_ATTEMPTS, fromLocker = null, retry = {} }) {
  for (const bucket of index.buckets) await withRetry(() => writer.ensureBucket(bucket), retry);
  const source = object => object.file ? join(storageDir, object.file) : null;
  const push = async object => {
    let bytes = source(object);
    if (!bytes) {
      if (!fromLocker) fail('object_unavailable');
      bytes = await fromLocker(object);
      if (md5Hex(bytes) !== object.md5) fail('locker_object_changed');
    }
    await withRetry(() => writer.upload(object, bytes), retry);
  };
  await runLanes(fanOut(index.objects.filter(o => o.file), copiers, o => md5Hex(objectPath(o))), perLane, push);
  const rounds = [];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const { slots, slotsMismatched, recopy, extras } = await compareStorage({ writer, index, copiers });
    rounds.push({ attempt, slots, slotsMismatched, recopy: recopy.length, extras });
    if (!slotsMismatched) return { ok: true, rounds, extras };
    if (attempt === maxAttempts || !recopy.length) break;
    await runLanes(fanOut(recopy, copiers, o => md5Hex(objectPath(o))), perLane, push);
  }
  return { ok: false, rounds, extras: rounds.at(-1)?.extras ?? 0 };
}

/**
 * List the destination and compare per slot. Destination objects that the
 * source does not have ("extras") are counted, left out of the comparison and
 * never deleted: the copy has no delete path at all.
 */
export async function compareStorage({ writer, index, copiers = DEFAULT_COPIERS, deep = false }) {
  const listed = (await mapOrdered(index.buckets, bucket => writer.listObjects(bucket.id))).flat();
  const wanted = new Set(index.objects.map(objectPath));
  const actual = listed.filter(object => wanted.has(objectPath(object)));
  const extras = listed.length - actual.length;
  const expectedSlots = slotChecksums(index.objects, copiers);
  const actualSlots = slotChecksums(actual, copiers);
  const byPath = new Map(actual.map(object => [objectPath(object), object]));
  // A matching slot checksum already proves path+size; the per-object pass
  // still runs everywhere because eTag content checks are not in the sum.
  const redo = fanOut(index.objects, copiers, o => md5Hex(objectPath(o))).map(lane => laneMismatches(lane, byPath));
  // deep: an object whose eTag is not a plain md5 (e.g. multipart) is re-read from the destination and md5'd.
  let digested = 0;
  if (deep && typeof writer.digest === 'function') {
    const lanes = fanOut(index.objects, copiers, o => md5Hex(objectPath(o)));
    const todo = [];
    for (const [i, lane] of lanes.entries()) {
      const flagged = new Set(redo[i]);
      for (const object of lane) {
        if (flagged.has(object) || object.kept || plainEtag(byPath.get(objectPath(object))?.eTag)) continue;
        digested++;
        todo.push({ i, object });
      }
    }
    // Digests run with bounded concurrency; mismatches are pushed in the original (lane, object) order.
    const limit = makeLimit(DIGEST_CONCURRENCY);
    const results = await Promise.all(todo.map(({ object }) => limit(() => writer.digest(object))));
    todo.forEach(({ i, object }, k) => { if (results[k] !== object.md5) redo[i].push(object); });
  }
  const slotsMismatched = expectedSlots.filter((value, i) => value !== actualSlots[i] || redo[i].length).length;
  return { slots: hexAssignment(copiers).length, slotsMismatched, recopy: redo.flat(), extras, digested };
}

/** Final read-only drift check. */
export async function verifyStorage({ writer, index, copiers = DEFAULT_COPIERS }) {
  const { slotsMismatched, extras } = await compareStorage({ writer, index, copiers });
  return { ok: slotsMismatched === 0, slotsMismatched, extras };
}
