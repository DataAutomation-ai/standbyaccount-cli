/**
 * Upload one capsule file (cloud/runner/capsule-zip.mjs) to the customer's own storage, and read it back for the check. Runs inside the
 * sealed copier only; tokens and keys come from the customer's sealed package and never leave this process or reach a log.
 *
 *   AWS S3        multipart upload, SigV4-signed here with node:crypto (no SDK), objects under <prefix>portabase/...
 *   Cloudflare R2 the same calls to a fixed host built from the account ID (path style, region auto)
 *   Backblaze B2  the same calls to a fixed host built from the bucket's region (path style)
 *   Google Drive  resumable upload into a "Portabase Capsules" folder (scope drive.file: only files this app made)
 *   Dropbox       upload session (start / append_v2 / finish) to /Portabase/ (inside the app folder for an App-folder app)
 *   OneDrive      upload session into the app's own folder (special/approot)
 *
 * Every function takes `fetchImpl` so tests run without the network. Errors carry fixed codes only (provider bodies are never kept: they
 * can quote account names and paths).
 */
import { createHash, createHmac } from 'node:crypto';
import { open } from 'node:fs/promises';
import { parseCapsuleFilename } from './capsule-build.mjs';

const fail = (code, extra = {}) => { throw Object.assign(new Error(code), { code, ...extra }); };
export const CAPSULE_PROVIDERS = Object.freeze(['standby-s3', 's3', 'r2', 'b2', 'google-drive', 'dropbox', 'onedrive']);

/** Read [start, start+length) of a local file. */
async function readPart(path, start, length) {
  const fh = await open(path, 'r');
  try {
    const buf = Buffer.alloc(length);
    const { bytesRead } = await fh.read(buf, 0, length, start);
    if (bytesRead !== length) fail('capsule_read_failed');
    return buf;
  } finally { await fh.close(); }
}

const status = (res, step) => fail('capsule_upload_refused', { http: res.status, step });

// ---------------------------------------------------------------- AWS S3 (SigV4)
const sha256hex = data => createHash('sha256').update(data).digest('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
const encodeKey = key => key.split('/').map(s => encodeURIComponent(s).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)).join('/');

/**
 * Cloudflare R2 speaks the S3 API: same signing and calls, a fixed host built ONLY from a 32-hex account ID, path style, region `auto`.
 * Nothing a customer types can change the scheme, host, port or path prefix.
 */
export const R2_ACCOUNT_RE = /^[a-f0-9]{32}$/;
export const R2_BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
export const R2_REGION = 'auto';
export function r2Host(accountId) {
  if (typeof accountId !== 'string' || !R2_ACCOUNT_RE.test(accountId)) fail('capsule_storage_unsupported');
  return `${accountId}.r2.cloudflarestorage.com`;
}

/**
 * Backblaze B2 speaks the S3 API too: a fixed host built ONLY from the region shown in the bucket's Endpoint (for example us-west-004),
 * path style. Bucket names: 6 to 63 characters, no dots.
 */
export const B2_REGION_RE = /^[a-z]{2}-[a-z]{2,12}-\d{3}$/;
export const B2_BUCKET_RE = /^[a-z0-9][a-z0-9-]{4,61}[a-z0-9]$/;
export function b2Host(region) {
  if (typeof region !== 'string' || !B2_REGION_RE.test(region)) fail('capsule_storage_unsupported');
  return `s3.${region}.backblazeb2.com`;
}

/** Where an S3 object lives: virtual-hosted style, path style for bucket names with dots (TLS wildcard). With `accountId`: Cloudflare R2, path style. With `b2`: Backblaze B2, path style. */
export function s3Url({ bucket, region, key, query = '', accountId = undefined, b2 = false }) {
  if (b2) {
    if (typeof bucket !== 'string' || !B2_BUCKET_RE.test(bucket)) fail('capsule_storage_unsupported');
    const host = b2Host(region), path = `/${bucket}/${encodeKey(key)}`;
    return { url: `https://${host}${path}${query ? `?${query}` : ''}`, host, path };
  }
  if (accountId !== undefined) {
    if (typeof bucket !== 'string' || !R2_BUCKET_RE.test(bucket)) fail('capsule_storage_unsupported');
    const host = r2Host(accountId), path = `/${bucket}/${encodeKey(key)}`;
    return { url: `https://${host}${path}${query ? `?${query}` : ''}`, host, path };
  }
  const host = bucket.includes('.') ? `s3.${region}.amazonaws.com` : `${bucket}.s3.${region}.amazonaws.com`;
  const path = bucket.includes('.') ? `/${bucket}/${encodeKey(key)}` : `/${encodeKey(key)}`;
  return { url: `https://${host}${path}${query ? `?${query}` : ''}`, host, path };
}

/** SigV4 headers for one S3 request. Payload hash is the real SHA-256 of the body (so S3 itself checks each part). */
export function signS3({ method, host, path, query = '', body = Buffer.alloc(0), region, accessKeyId, secretAccessKey, sessionToken = null, now = new Date(), extraHeaders = {} }) {
  const amzDate = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amzDate.slice(0, 8);
  const payloadHash = sha256hex(body);
  const headers = { host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate, ...(sessionToken ? { 'x-amz-security-token': sessionToken } : {}), ...extraHeaders };
  const names = Object.keys(headers).map(h => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim()]));
  const canonicalQuery = query.split('&').filter(Boolean).map(p => { const [k, v = ''] = p.split('='); return [k, v]; })
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join('&');
  const canonical = [method, path, canonicalQuery, names.map(n => `${n}:${lower[n]}\n`).join(''), names.join(';'), payloadHash].join('\n');
  const scope = `${date}/${region}/s3/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonical)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, date), region), 's3'), 'aws4_request');
  const signature = createHmac('sha256', key).update(toSign).digest('hex');
  const out = { ...headers, Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}` };
  delete out.host;
  return out;
}

const S3_PART = 64 * 1024 * 1024;
async function s3Request(fetchImpl, auth, { method, key, query = '', body, step, extraHeaders = {}, accept = [] }) {
  const r2 = auth.provider === 'r2';
  const region = r2 ? R2_REGION : auth.region;
  const { url, host, path } = s3Url({ bucket: auth.bucket, region, key, query, ...(r2 ? { accountId: auth.accountId } : {}), ...(auth.provider === 'b2' ? { b2: true } : {}) });
  const headers = signS3({ method, host, path, query, body: body || Buffer.alloc(0), region, accessKeyId: auth.accessKeyId, secretAccessKey: auth.secretAccessKey, sessionToken: auth.sessionToken || null, extraHeaders });
  const res = await fetchImpl(url, { method, headers, ...(body ? { body } : {}), redirect: 'error' }).catch(() => fail('capsule_upload_unreachable', { step }));
  if (!res.ok && !accept.includes(res.status)) status(res, step);
  return res;
}

/**
 * Capsules are only ever ADDED (owner 2026-11-27): an existing object is never replaced. Two guards, because S3 would otherwise overwrite
 * a key silently: a HEAD before anything is uploaded (an existing key stops the run; a 403 means this key pair may not read, so the second
 * guard alone applies), and `If-None-Match: *` on the request that completes the upload (S3 refuses with 412, or 409 while another upload
 * of the same key is completing). Either one is the fixed code capsule_name_taken. Nothing is deleted, ever, but the abort of THIS
 * unfinished multipart upload below.
 * Backblaze B2 documents no conditional write, so the second guard cannot be relied on there: the HEAD must answer "not found", and a key
 * that may not read stops the run (capsule_storage_needs_read). The read-back needs that permission anyway.
 */
const NAME_TAKEN = 'capsule_name_taken';
async function s3KeyIsFree(fetchImpl, auth, key) {
  const res = await s3Request(fetchImpl, auth, { method: 'HEAD', key, step: 'exists', accept: [403, 404] });
  if (res.ok) fail(NAME_TAKEN);
  if (auth.provider === 'b2' && res.status !== 404) fail('capsule_storage_needs_read');
}

async function uploadS3({ file, size, name, auth, fetchImpl, chunkBytes = S3_PART }) {
  const key = `${String(auth.prefix || '').replace(/^\/+/, '')}${auth.prefix && !String(auth.prefix).endsWith('/') ? '/' : ''}${name}`;
  await s3KeyIsFree(fetchImpl, auth, key);
  const created = await (await s3Request(fetchImpl, auth, { method: 'POST', key, query: 'uploads=', step: 'create' })).text();
  const uploadId = /<UploadId>([^<]+)<\/UploadId>/.exec(created)?.[1];
  if (!uploadId) fail('capsule_upload_refused', { step: 'create' });
  const qid = encodeURIComponent(uploadId);
  const parts = [];
  try {
    for (let start = 0, n = 1; start < size || (size === 0 && n === 1); start += chunkBytes, n++) {
      const body = await readPart(file, start, Math.min(chunkBytes, size - start));
      const res = await s3Request(fetchImpl, auth, { method: 'PUT', key, query: `partNumber=${n}&uploadId=${qid}`, body, step: 'part' });
      const etag = res.headers.get('etag');
      if (!etag) fail('capsule_upload_refused', { step: 'part' });
      parts.push(`<Part><PartNumber>${n}</PartNumber><ETag>${etag.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</ETag></Part>`);
      if (size === 0) break;
    }
    const done = Buffer.from(`<CompleteMultipartUpload>${parts.join('')}</CompleteMultipartUpload>`);
    const completed = await s3Request(fetchImpl, auth, { method: 'POST', key, query: `uploadId=${qid}`, body: done, step: 'complete', ...(auth.provider === 'b2' ? {} : { extraHeaders: { 'If-None-Match': '*' } }), accept: [409, 412] });
    if (completed.status === 409 || completed.status === 412) fail(NAME_TAKEN);
    const text = await completed.text();
    if (/<Code>(PreconditionFailed|ConditionalRequestConflict)<\/Code>/.test(text)) fail(NAME_TAKEN);
    if (/<Error>/.test(text)) fail('capsule_upload_refused', { step: 'complete' }); // S3 can answer 200 with an error body here
  } catch (error) {
    await s3Request(fetchImpl, auth, { method: 'DELETE', key, query: `uploadId=${qid}`, step: 'abort' }).catch(() => {});
    throw error;
  }
  if (auth.provider === 'r2') return { provider: 'r2', ref: { bucket: auth.bucket, region: R2_REGION, key }, where: `r2://${auth.bucket}/${key}` };
  if (auth.provider === 'b2') return { provider: 'b2', ref: { bucket: auth.bucket, region: auth.region, key }, where: `b2://${auth.bucket}/${key}` };
  return { provider: 's3', ref: { bucket: auth.bucket, region: auth.region, key }, where: `s3://${auth.bucket}/${key}` };
}
async function downloadS3({ ref, auth, fetchImpl }) {
  const res = await s3Request(fetchImpl, { ...auth, bucket: ref.bucket, region: ref.region }, { method: 'GET', key: ref.key, step: 'read_back' });
  return res.body;
}

// ---------------------------------------------------------------- Google Drive
const DRIVE = 'https://www.googleapis.com';
const DRIVE_CHUNK = 32 * 256 * 1024 * 4; // 32 MiB, a multiple of 256 KiB as Drive requires
const DRIVE_FOLDER = 'Portabase Capsules';
async function driveFolder(fetchImpl, token) {
  const q = encodeURIComponent(`name='${DRIVE_FOLDER}' and mimeType='application/vnd.google-apps.folder' and trashed=false`);
  const found = await fetchImpl(`${DRIVE}/drive/v3/files?q=${q}&fields=files(id)&spaces=drive`, { headers: { Authorization: `Bearer ${token}` } }).catch(() => fail('capsule_upload_unreachable', { step: 'folder' }));
  if (!found.ok) status(found, 'folder');
  const id = (await found.json())?.files?.[0]?.id;
  if (id) return id;
  const made = await fetchImpl(`${DRIVE}/drive/v3/files?fields=id`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: DRIVE_FOLDER, mimeType: 'application/vnd.google-apps.folder' }) }).catch(() => fail('capsule_upload_unreachable', { step: 'folder' }));
  if (!made.ok) status(made, 'folder');
  return (await made.json()).id || fail('capsule_upload_refused', { step: 'folder' });
}
async function uploadDrive({ file, size, name, auth, fetchImpl, chunkBytes = DRIVE_CHUNK }) {
  const token = auth.accessToken;
  const folder = await driveFolder(fetchImpl, token);
  const init = await fetchImpl(`${DRIVE}/upload/drive/v3/files?uploadType=resumable&fields=id`, { method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json; charset=UTF-8', 'X-Upload-Content-Type': 'application/zip', 'X-Upload-Content-Length': String(size) },
    body: JSON.stringify({ name, parents: [folder], mimeType: 'application/zip' }) }).catch(() => fail('capsule_upload_unreachable', { step: 'create' }));
  if (!init.ok) status(init, 'create');
  const session = init.headers.get('location') || fail('capsule_upload_refused', { step: 'create' });
  let id = null;
  for (let start = 0; start < size || size === 0; start += chunkBytes) {
    const len = Math.min(chunkBytes, size - start);
    const body = await readPart(file, start, len);
    const range = size === 0 ? 'bytes */0' : `bytes ${start}-${start + len - 1}/${size}`;
    const res = await fetchImpl(session, { method: 'PUT', headers: { 'Content-Length': String(len), 'Content-Range': range }, body }).catch(() => fail('capsule_upload_unreachable', { step: 'part' }));
    if (res.status === 308) continue;
    if (!res.ok) status(res, 'part');
    id = (await res.json())?.id;
    break;
  }
  if (!id) fail('capsule_upload_refused', { step: 'complete' });
  return { provider: 'google-drive', ref: { id }, where: `Google Drive: ${DRIVE_FOLDER}/${name}` };
}
async function downloadDrive({ ref, auth, fetchImpl }) {
  const res = await fetchImpl(`${DRIVE}/drive/v3/files/${encodeURIComponent(ref.id)}?alt=media`, { headers: { Authorization: `Bearer ${auth.accessToken}` } }).catch(() => fail('capsule_upload_unreachable', { step: 'read_back' }));
  if (!res.ok) status(res, 'read_back');
  return res.body;
}

// ---------------------------------------------------------------- Dropbox
const DBX = 'https://content.dropboxapi.com/2';
const DBX_CHUNK = 64 * 1024 * 1024; // under Dropbox's 150 MB per request
const dbxArg = obj => JSON.stringify(obj).replace(/[\u007f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
async function dbxCall(fetchImpl, token, path, arg, body, step) {
  // Uploads carry bytes (octet-stream); a download sends no body and no Content-Type (Dropbox refuses a binary type there).
  const headers = { Authorization: `Bearer ${token}`, 'Dropbox-API-Arg': dbxArg(arg), ...(body !== undefined ? { 'Content-Type': 'application/octet-stream' } : {}) };
  const res = await fetchImpl(`${DBX}/${path}`, { method: 'POST', headers, ...(body !== undefined ? { body } : {}) })
    .catch(() => fail('capsule_upload_unreachable', { step }));
  if (!res.ok) status(res, step);
  return res;
}
async function uploadDropbox({ file, size, name, auth, fetchImpl, chunkBytes = DBX_CHUNK }) {
  const token = auth.accessToken;
  const first = await readPart(file, 0, Math.min(chunkBytes, size));
  const sessionId = (await (await dbxCall(fetchImpl, token, 'files/upload_session/start', { close: false }, first, 'create')).json())?.session_id
    || fail('capsule_upload_refused', { step: 'create' });
  let offset = first.length;
  while (offset < size) {
    const body = await readPart(file, offset, Math.min(chunkBytes, size - offset));
    await dbxCall(fetchImpl, token, 'files/upload_session/append_v2', { cursor: { session_id: sessionId, offset }, close: false }, body, 'part');
    offset += body.length;
  }
  const meta = await (await dbxCall(fetchImpl, token, 'files/upload_session/finish',
    { cursor: { session_id: sessionId, offset }, commit: { path: `/Portabase/${name}`, mode: 'add', autorename: true, mute: true } }, Buffer.alloc(0), 'complete')).json();
  if (!meta?.id) fail('capsule_upload_refused', { step: 'complete' });
  return { provider: 'dropbox', ref: { id: meta.id }, where: `Dropbox: ${meta.path_display || `/Portabase/${name}`}` };
}
async function downloadDropbox({ ref, auth, fetchImpl }) {
  const res = await dbxCall(fetchImpl, auth.accessToken, 'files/download', { path: ref.id }, undefined, 'read_back');
  return res.body;
}

// ---------------------------------------------------------------- OneDrive (Microsoft Graph)
const GRAPH = 'https://graph.microsoft.com/v1.0';
const OD_CHUNK = 320 * 1024 * 160; // 50 MiB: a multiple of 320 KiB, under Graph's 60 MiB per request
async function uploadOneDrive({ file, size, name, auth, fetchImpl, chunkBytes = OD_CHUNK }) {
  const create = await fetchImpl(`${GRAPH}/me/drive/special/approot:/${encodeURIComponent(name)}:/createUploadSession`, { method: 'POST',
    headers: { Authorization: `Bearer ${auth.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'rename' } }) }).catch(() => fail('capsule_upload_unreachable', { step: 'create' }));
  if (!create.ok) status(create, 'create');
  const uploadUrl = (await create.json())?.uploadUrl || fail('capsule_upload_refused', { step: 'create' });
  if (size === 0) fail('capsule_empty');
  let item = null;
  for (let start = 0; start < size; start += chunkBytes) {
    const len = Math.min(chunkBytes, size - start);
    const body = await readPart(file, start, len);
    // The upload URL carries its own authorisation: no Authorization header (Graph refuses one there).
    const res = await fetchImpl(uploadUrl, { method: 'PUT', headers: { 'Content-Length': String(len), 'Content-Range': `bytes ${start}-${start + len - 1}/${size}` }, body })
      .catch(() => fail('capsule_upload_unreachable', { step: 'part' }));
    if (res.status === 202) continue;
    if (!res.ok) status(res, 'part');
    item = await res.json();
  }
  if (!item?.id) fail('capsule_upload_refused', { step: 'complete' });
  return { provider: 'onedrive', ref: { id: item.id }, where: `OneDrive: Apps/${item.name || name}` };
}
async function downloadOneDrive({ ref, auth, fetchImpl }) {
  const res = await fetchImpl(`${GRAPH}/me/drive/items/${encodeURIComponent(ref.id)}/content`, { headers: { Authorization: `Bearer ${auth.accessToken}` } })
    .catch(() => fail('capsule_upload_unreachable', { step: 'read_back' }));
  if (!res.ok) status(res, 'read_back');
  return res.body;
}

/** R2 and B2 share the S3 code: the auth says which host rules apply. */
const withProvider = (provider, auth) => (provider === 'r2' || provider === 'b2' ? { ...auth, provider } : auth);

const UPLOADERS = { s3: uploadS3, r2: uploadS3, b2: uploadS3, 'google-drive': uploadDrive, dropbox: uploadDropbox, onedrive: uploadOneDrive };
const DOWNLOADERS = { s3: downloadS3, r2: downloadS3, b2: downloadS3, 'google-drive': downloadDrive, dropbox: downloadDropbox, onedrive: downloadOneDrive };

const xmlVal = (chunk, tag) => {
  const m = new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(chunk);
  return m ? m[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'") : '';
};
const sortNewest = list => [...list].sort((a, b) => Date.parse(b.modifiedAt || 0) - Date.parse(a.modifiedAt || 0));

async function listS3({ auth, fetchImpl }) {
  const prefix = `${String(auth.prefix || '').replace(/^\/+/, '')}${auth.prefix && !String(auth.prefix).endsWith('/') ? '/' : ''}`;
  const query = `list-type=2&max-keys=100${prefix ? `&prefix=${encodeURIComponent(prefix)}` : ''}`;
  const res = await s3Request(fetchImpl, auth, { method: 'GET', key: '', query, step: 'list' });
  const xml = await res.text();
  const out = [];
  for (const m of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
    const key = xmlVal(m[1], 'Key');
    if (!key.endsWith('.pbenc')) continue;
    const name = key.split('/').pop() || key;
    const bytes = Number(xmlVal(m[1], 'Size'));
    const modifiedAt = xmlVal(m[1], 'LastModified') || null;
    out.push({ name, ref: { key }, bytes: Number.isFinite(bytes) ? bytes : null, modifiedAt });
  }
  return sortNewest(out);
}

async function listDropbox({ auth, fetchImpl }) {
  const res = await fetchImpl('https://api.dropboxapi.com/2/files/list_folder', {
    method: 'POST',
    headers: { Authorization: `Bearer ${auth.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ path: '/Portabase', limit: 100 }),
  }).catch(() => fail('capsule_upload_unreachable', { step: 'list' }));
  if (res.status === 409) return []; // folder does not exist yet
  if (!res.ok) status(res, 'list');
  const data = await res.json().catch(() => ({}));
  const out = (Array.isArray(data?.entries) ? data.entries : [])
    .filter(e => e?.['.tag'] === 'file' && typeof e.name === 'string' && e.name.endsWith('.pbenc'))
    .map(e => ({ name: e.name, ref: { id: e.id || e.path_lower }, bytes: Number.isFinite(e.size) ? e.size : null, modifiedAt: e.server_modified || e.client_modified || null }));
  return sortNewest(out);
}

async function listDrive({ auth, fetchImpl }) {
  const q = encodeURIComponent("name contains '.pbenc' and trashed = false");
  const fields = encodeURIComponent('files(id,name,size,modifiedTime)');
  const res = await fetchImpl(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=${fields}&orderBy=modifiedTime%20desc&pageSize=100`, {
    headers: { Authorization: `Bearer ${auth.accessToken}` },
  }).catch(() => fail('capsule_upload_unreachable', { step: 'list' }));
  if (!res.ok) status(res, 'list');
  const data = await res.json().catch(() => ({}));
  const out = (Array.isArray(data?.files) ? data.files : [])
    .filter(f => typeof f?.name === 'string' && f.name.endsWith('.pbenc') && typeof f.id === 'string')
    .map(f => ({ name: f.name, ref: { id: f.id }, bytes: Number.isFinite(Number(f.size)) ? Number(f.size) : null, modifiedAt: f.modifiedTime || null }));
  return sortNewest(out);
}

const LISTERS = { s3: listS3, r2: listS3, b2: listS3, 'google-drive': listDrive, dropbox: listDropbox };

/** List saved `.pbenc` capsules in the customer's storage, newest first. */
export async function listCapsules({ provider, auth, fetchImpl = globalThis.fetch }) {
  if (provider === 'standby-s3') {
    if (!auth || typeof auth.list !== 'function') fail('capsule_storage_not_configured');
    const rows = await auth.list();
    return Array.isArray(rows) ? rows.map(row => ({ ...row, lineage: parseCapsuleFilename(row?.name || '') })) : rows;
  }
  const list = LISTERS[provider] || fail('unsupported_storage_provider');
  const rows = await list({ auth: withProvider(provider, auth), fetchImpl });
  return Array.isArray(rows) ? rows.map(row => ({ ...row, lineage: parseCapsuleFilename(row?.name || '') })) : rows;
}

/** Upload the capsule. `auth` is the S3 entry ({bucket, region, prefix, accessKeyId, secretAccessKey, sessionToken?}) or { accessToken }. */
export async function uploadCapsule({ provider, file, size, name, auth, fetchImpl = globalThis.fetch, chunkBytes = undefined }) {
  if (provider === 'standby-s3') {
    if (!auth || typeof auth.upload !== 'function') fail('capsule_storage_not_configured');
    return auth.upload({ file, size, name });
  }
  const up = UPLOADERS[provider] || fail('unsupported_storage_provider');
  return up({ file, size, name, auth: withProvider(provider, auth), fetchImpl, ...(chunkBytes ? { chunkBytes } : {}) });
}

/** The uploaded capsule as a byte stream, read back from the customer's storage (for the SHA-256 check). */
export async function downloadCapsule({ provider, ref, auth, fetchImpl = globalThis.fetch }) {
  if (provider === 'standby-s3') {
    if (!auth || typeof auth.download !== 'function') fail('capsule_storage_not_configured');
    const body = await auth.download({ ref });
    if (!body) fail('capsule_upload_refused', { step: 'read_back' });
    return body;
  }
  const down = DOWNLOADERS[provider] || fail('unsupported_storage_provider');
  const body = await down({ ref, auth: withProvider(provider, auth), fetchImpl });
  if (!body) fail('capsule_upload_refused', { step: 'read_back' });
  return body;
}
