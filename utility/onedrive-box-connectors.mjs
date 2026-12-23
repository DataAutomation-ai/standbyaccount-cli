/**
 * OneDrive (Microsoft Graph) and Box connectors.
 *
 * Same job as the Dropbox and Google Drive connectors in cloud-storage-connectors.mjs: sign in once with OAuth, then
 * upload a capsule folder (any size, in slices), check it, and download it again for a restore.
 *
 * Rules these two follow:
 *  - No simulation and no fallback. A failure is the provider's real error, never a made-up success.
 *  - Files are read in slices, so a multi-gigabyte capsule never sits in memory.
 *  - Both providers rotate the refresh token when it is used. The new one is handed to `opts.onRefreshToken`; a caller
 *    that does not store it will be locked out, so the hosted service must (Box refresh tokens work only once).
 *  - OneDrive asks only for the private app folder (Files.ReadWrite.AppFolder), never the customer's whole drive.
 *  - Bytes are checked by size on every file, and by hash wherever the provider returns one (Box: SHA-1, always;
 *    OneDrive personal: SHA-256; OneDrive for work or school returns only quickXorHash, so size is the check there and the
 *    capsule's own per-part SHA-256 covers the bytes).
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const ONEDRIVE_SCOPE = 'Files.ReadWrite.AppFolder offline_access User.Read';
export const ONEDRIVE_AUTHORIZE_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize';
export const ONEDRIVE_TOKEN_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
export const GRAPH = 'https://graph.microsoft.com/v1.0';
export const BOX_AUTHORIZE_URL = 'https://account.box.com/api/oauth2/authorize';
export const BOX_TOKEN_URL = 'https://api.box.com/oauth2/token';
export const BOX_API = 'https://api.box.com/2.0';
export const BOX_UPLOAD_API = 'https://upload.box.com/api/2.0';

/** OneDrive wants every slice to be a multiple of 320 KiB. 32 x 320 KiB = 10 MiB. */
export const ONEDRIVE_CHUNK = 32 * 327680;
/** Box simple upload is limited to 50 MB; above this we use its chunked upload session instead. */
export const BOX_SIMPLE_LIMIT = 20 * 1024 * 1024;

const MAX_TRIES = 5;
const sleep = ms => new Promise(done => setTimeout(done, ms));

class ConnectorError extends Error {
  constructor(provider, message, status, code) {
    super(message);
    this.name = 'ConnectorError';
    this.provider = provider;
    if (status !== undefined) this.status = status;
    if (code) this.code = code;
  }
}

/** Never put a response body in an error unfiltered: keep only the provider's short error fields. */
async function providerMessage(res) {
  let text = '';
  try { text = await res.text(); } catch { /* no body */ }
  try {
    const json = JSON.parse(text);
    const err = json.error;
    const parts = [
      typeof err === 'string' ? err : err?.code,
      json.error_description || json.message || err?.message,
    ].filter(part => typeof part === 'string' && part).map(part => part.slice(0, 200));
    if (parts.length) return parts.join(': ');
  } catch { /* not JSON */ }
  return '';
}

async function fail(provider, what, res, code) {
  const detail = await providerMessage(res);
  throw new ConnectorError(provider, `${what} (${res.status})${detail ? `: ${detail}` : ''}`, res.status, code);
}

function retryDelay(res, attempt) {
  const header = Number(res.headers?.get?.('retry-after'));
  if (Number.isFinite(header) && header >= 0) return Math.min(header, 120) * 1000;
  return Math.min(500 * 2 ** attempt, 15000);
}

/** fetch with retry on throttling (429) and server errors. Network failures retry too. */
async function request(fetchImpl, url, init, { tries = MAX_TRIES, delay = sleep } = {}) {
  let last;
  for (let attempt = 0; attempt < tries; attempt += 1) {
    let res;
    try {
      res = await fetchImpl(url, init);
    } catch (error) {
      last = error;
      if (attempt + 1 < tries) { await delay(Math.min(500 * 2 ** attempt, 15000)); continue; }
      throw last;
    }
    if ((res.status === 429 || res.status >= 500) && attempt + 1 < tries) {
      await delay(retryDelay(res, attempt));
      continue;
    }
    return res;
  }
  throw last || new Error('request failed');
}

/* ───────────────────────────── file helpers ───────────────────────────── */

export function listCapsuleFiles(capsuleDir) {
  const files = fs.readdirSync(capsuleDir)
    .filter(name => !name.startsWith('.') && fs.statSync(path.join(capsuleDir, name)).isFile())
    .sort();
  if (!files.length) throw new Error(`Capsule directory is empty: ${capsuleDir}`);
  return files;
}

export function hashFile(filePath, algorithm, encoding = 'hex') {
  return new Promise((resolve, reject) => {
    const hash = createHash(algorithm);
    fs.createReadStream(filePath)
      .on('data', chunk => hash.update(chunk))
      .on('error', reject)
      .on('end', () => resolve(hash.digest(encoding)));
  });
}

async function readSlice(handle, start, length) {
  const buffer = Buffer.allocUnsafe(length);
  let filled = 0;
  while (filled < length) {
    const { bytesRead } = await handle.read(buffer, filled, length - filled, start + filled);
    if (!bytesRead) break;
    filled += bytesRead;
  }
  return filled === length ? buffer : buffer.subarray(0, filled);
}

/** A remote folder path made safe to embed: no traversal, no empty parts, no characters either service forbids. */
export function cleanRemotePath(value, fallback = 'Portabase') {
  const parts = String(value || fallback).split(/[\\/]+/).filter(Boolean);
  for (const part of parts) {
    if (part === '.' || part === '..') throw new Error('The folder path must not contain "." or "..".');
    if (/["*:<>?|\u0000-\u001f]/.test(part)) throw new Error(`The folder name "${part}" has a character OneDrive and Box do not allow.`);
  }
  if (!parts.length) return fallback;
  return parts.join('/');
}

/* ───────────────────────────── token renewal ───────────────────────────── */

async function renew(provider, url, form, opts, fetchImpl) {
  const res = await request(fetchImpl, url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(form).toString(),
  }, { delay: opts.delay });
  if (!res.ok) {
    const needsReconnect = res.status === 400 || res.status === 401;
    await fail(provider, `${provider} sign-in renewal failed`, res, needsReconnect ? `${provider}_needs_reconnect` : undefined);
  }
  const data = await res.json();
  if (!data.access_token) throw new ConnectorError(provider, `${provider} did not return an access token.`, 502);
  // The provider has now retired the refresh token we sent. Hand the replacement to the owner of the connection.
  if (data.refresh_token && typeof opts.onRefreshToken === 'function') await opts.onRefreshToken(data.refresh_token);
  return { accessToken: data.access_token, refreshToken: data.refresh_token || null, expiresIn: Number(data.expires_in) || null };
}

export async function resolveOneDriveAccessToken(opts = {}) {
  if (opts.accessToken) return opts.accessToken;
  if (!opts.refreshToken) throw new ConnectorError('onedrive', 'OneDrive is not connected: no sign-in token was supplied.', 401, 'onedrive_not_connected');
  if (!opts.clientId) throw new ConnectorError('onedrive', 'OneDrive needs the app client ID to renew a sign-in.', 500, 'onedrive_not_configured');
  const form = {
    grant_type: 'refresh_token', refresh_token: opts.refreshToken, client_id: opts.clientId, scope: ONEDRIVE_SCOPE,
  };
  if (opts.clientSecret) form.client_secret = opts.clientSecret;
  return (await renew('onedrive', opts.tokenUrl || ONEDRIVE_TOKEN_URL, form, opts, opts.fetchImpl || globalThis.fetch)).accessToken;
}

export async function resolveBoxAccessToken(opts = {}) {
  if (opts.accessToken) return opts.accessToken;
  if (!opts.refreshToken) throw new ConnectorError('box', 'Box is not connected: no sign-in token was supplied.', 401, 'box_not_connected');
  if (!opts.clientId || !opts.clientSecret) throw new ConnectorError('box', 'Box needs the app client ID and secret to renew a sign-in.', 500, 'box_not_configured');
  const form = {
    grant_type: 'refresh_token', refresh_token: opts.refreshToken, client_id: opts.clientId, client_secret: opts.clientSecret,
  };
  return (await renew('box', opts.tokenUrl || BOX_TOKEN_URL, form, opts, opts.fetchImpl || globalThis.fetch)).accessToken;
}

/* ═════════════════════════════════ OneDrive ═════════════════════════════════ */

const auth = token => ({ Authorization: `Bearer ${token}` });
/** Graph addresses an item by path inside the app folder: special/approot:/a/b/c.ext: */
const appRootPath = remote => `${GRAPH}/me/drive/special/approot:/${remote.split('/').map(encodeURIComponent).join('/')}`;

export async function testOneDriveConnection(opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const token = await resolveOneDriveAccessToken(opts);
  const res = await request(fetchImpl, `${GRAPH}/me/drive?$select=id,driveType,owner,quota`, { headers: auth(token) }, { delay: opts.delay });
  if (!res.ok) await fail('onedrive', 'OneDrive check failed', res);
  const drive = await res.json();
  const owner = drive.owner?.user || {};
  return {
    ok: true,
    provider: 'onedrive',
    driveType: drive.driveType || null,
    accountEmail: owner.email || null,
    displayName: owner.displayName || owner.email || null,
    usedBytes: drive.quota?.used ?? null,
    allocatedBytes: drive.quota?.total ?? null,
    folderPath,
  };
}

/** Upload one file through a Graph upload session: slices of 10 MiB, resumable if a reply is lost. */
async function uploadOneDriveFile({ fetchImpl, token, remote, filePath, size, delay, chunk }) {
  const start = await request(fetchImpl, `${appRootPath(remote)}:/createUploadSession`, {
    method: 'POST',
    headers: { ...auth(token), 'Content-Type': 'application/json' },
    body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'replace' } }),
  }, { delay });
  if (!start.ok) await fail('onedrive', `OneDrive could not start the upload of ${path.basename(filePath)}`, start);
  const { uploadUrl } = await start.json();
  if (!uploadUrl) throw new ConnectorError('onedrive', 'OneDrive did not return an upload address.', 502);

  // An empty file cannot use an upload session (no range to send); a capsule never has one, so refuse clearly.
  if (size === 0) throw new ConnectorError('onedrive', `${path.basename(filePath)} is empty and cannot be uploaded.`, 400);

  const handle = await fs.promises.open(filePath, 'r');
  try {
    let offset = 0;
    let item = null;
    while (offset < size) {
      const end = Math.min(offset + chunk, size) - 1;
      const body = await readSlice(handle, offset, end - offset + 1);
      if (body.length !== end - offset + 1) throw new ConnectorError('onedrive', `${path.basename(filePath)} changed while it was being uploaded.`, 409);
      // The upload address carries its own authorisation: sending the bearer token to it is refused.
      const res = await request(fetchImpl, uploadUrl, {
        method: 'PUT',
        headers: { 'Content-Length': String(body.length), 'Content-Range': `bytes ${offset}-${end}/${size}` },
        body,
      }, { delay });
      if (res.status === 200 || res.status === 201) { item = await res.json(); offset = size; break; }
      if (res.status === 202) {
        const next = (await res.json())?.nextExpectedRanges?.[0];
        const nextStart = Number(String(next || '').split('-')[0]);
        offset = Number.isFinite(nextStart) && nextStart >= offset ? nextStart : end + 1;
        continue;
      }
      if (res.status === 416) {
        // A reply was lost after the slice landed: ask the session where it stands and carry on from there.
        const status = await request(fetchImpl, uploadUrl, { method: 'GET' }, { delay });
        if (!status.ok) await fail('onedrive', 'OneDrive upload could not resume', status);
        const next = (await status.json())?.nextExpectedRanges?.[0];
        const nextStart = Number(String(next || '').split('-')[0]);
        if (!Number.isFinite(nextStart)) throw new ConnectorError('onedrive', 'OneDrive upload could not resume.', 502);
        offset = nextStart;
        continue;
      }
      await fail('onedrive', `OneDrive upload failed for ${path.basename(filePath)}`, res);
    }
    if (!item) throw new ConnectorError('onedrive', `OneDrive never confirmed ${path.basename(filePath)}.`, 502);
    return item;
  } finally {
    await handle.close();
  }
}

export async function uploadCapsuleToOneDrive(capsuleDir, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const capsuleId = path.basename(capsuleDir);
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const files = listCapsuleFiles(capsuleDir);
  const token = await resolveOneDriveAccessToken(opts);
  const chunk = opts.chunkSize || ONEDRIVE_CHUNK;
  if (chunk % 327680 !== 0) throw new Error('OneDrive slices must be a multiple of 320 KiB.');

  const filesUploaded = [];
  const sha256Checksums = {};
  for (const name of files) {
    const filePath = path.join(capsuleDir, name);
    const size = fs.statSync(filePath).size;
    const sha256 = await hashFile(filePath, 'sha256');
    const item = await uploadOneDriveFile({
      fetchImpl, token, remote: `${folderPath}/${capsuleId}/${name}`, filePath, size, delay: opts.delay, chunk,
    });
    if (Number(item.size) !== size) {
      throw new ConnectorError('onedrive', `OneDrive size mismatch on ${name}: sent ${size} bytes, OneDrive holds ${item.size}.`, 502, 'size_mismatch');
    }
    const remoteSha = item.file?.hashes?.sha256Hash;
    if (remoteSha && remoteSha.toLowerCase() !== sha256) {
      throw new ConnectorError('onedrive', `OneDrive sha256 mismatch on ${name}.`, 502, 'hash_mismatch');
    }
    sha256Checksums[name] = sha256;
    filesUploaded.push({ name, id: item.id, size, sha256Checksum: sha256, hashChecked: Boolean(remoteSha), verified: true });
  }
  return {
    destination: `onedrive:${folderPath}/${capsuleId}`,
    verified: true,
    mode: 'onedrive-graph',
    filesUploaded,
    sha256Checksums,
  };
}

async function listOneDriveFolder(fetchImpl, token, remote, delay) {
  const items = [];
  let url = `${appRootPath(remote)}:/children?$select=id,name,size,file,@microsoft.graph.downloadUrl&$top=200`;
  while (url) {
    const res = await request(fetchImpl, url, { headers: auth(token) }, { delay });
    if (res.status === 404) return null;
    if (!res.ok) await fail('onedrive', 'OneDrive folder listing failed', res);
    const page = await res.json();
    items.push(...(page.value || []));
    url = page['@odata.nextLink'] || null;
  }
  return items.filter(item => item.file);
}

export async function verifyOneDriveCapsule(capsuleId, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const token = await resolveOneDriveAccessToken(opts);
  const items = await listOneDriveFolder(fetchImpl, token, `${folderPath}/${capsuleId}`, opts.delay);
  return { verified: Boolean(items && items.length), destination: `onedrive:${folderPath}/${capsuleId}`, fileCount: items ? items.length : 0 };
}

/** Download every file of a capsule folder into localDir. Returns the file names. */
export async function downloadCapsuleFromOneDrive(remoteFolder, localDir, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const remote = cleanRemotePath(remoteFolder);
  const token = await resolveOneDriveAccessToken(opts);
  const items = await listOneDriveFolder(fetchImpl, token, remote, opts.delay);
  if (!items || !items.length) throw new ConnectorError('onedrive', `No capsule found at OneDrive folder ${remote}.`, 404);
  fs.mkdirSync(localDir, { recursive: true });
  const names = [];
  for (const item of items) {
    if (item.name !== path.basename(item.name) || item.name.startsWith('.')) throw new ConnectorError('onedrive', `Refusing an unsafe file name in the capsule folder: ${item.name}`, 400);
    // The pre-signed address needs no bearer token; fall back to the content endpoint if Graph did not include it.
    const direct = item['@microsoft.graph.downloadUrl'];
    const res = await request(fetchImpl, direct || `${GRAPH}/me/drive/items/${encodeURIComponent(item.id)}/content`, direct ? {} : { headers: auth(token) }, { delay: opts.delay });
    if (!res.ok || !res.body) await fail('onedrive', `OneDrive download failed for ${item.name}`, res);
    await streamToFile(res.body, path.join(localDir, item.name));
    if (fs.statSync(path.join(localDir, item.name)).size !== Number(item.size)) {
      throw new ConnectorError('onedrive', `Downloaded size of ${item.name} does not match OneDrive.`, 502, 'size_mismatch');
    }
    names.push(item.name);
  }
  return names;
}

async function streamToFile(webStream, target) {
  const out = fs.createWriteStream(target);
  try {
    for await (const piece of webStream) {
      if (!out.write(piece)) await new Promise(resolve => out.once('drain', resolve));
    }
  } finally {
    await new Promise((resolve, reject) => { out.end(error => (error ? reject(error) : resolve())); });
  }
}

/* ═════════════════════════════════ Box ═════════════════════════════════ */

const boxJson = token => ({ ...auth(token), 'Content-Type': 'application/json' });

export async function testBoxConnection(opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const token = await resolveBoxAccessToken(opts);
  const res = await request(fetchImpl, `${BOX_API}/users/me?fields=id,name,login,space_amount,space_used`, { headers: auth(token) }, { delay: opts.delay });
  if (!res.ok) await fail('box', 'Box check failed', res);
  const me = await res.json();
  return {
    ok: true,
    provider: 'box',
    accountEmail: me.login || null,
    displayName: me.name || me.login || null,
    usedBytes: me.space_used ?? null,
    allocatedBytes: me.space_amount ?? null,
    folderPath,
  };
}

async function boxFindFolder(fetchImpl, token, parentId, name, delay) {
  let offset = 0;
  for (;;) {
    const res = await request(fetchImpl, `${BOX_API}/folders/${parentId}/items?fields=id,name,type&limit=1000&offset=${offset}`, { headers: auth(token) }, { delay });
    if (!res.ok) await fail('box', 'Box folder listing failed', res);
    const page = await res.json();
    const hit = (page.entries || []).find(entry => entry.type === 'folder' && entry.name === name);
    if (hit) return hit.id;
    offset += (page.entries || []).length;
    if (!page.entries?.length || offset >= (page.total_count || 0)) return null;
  }
}

/** Find or create one folder level. Box answers 409 with the existing id if two runs race. */
async function boxEnsureFolder(fetchImpl, token, parentId, name, delay) {
  const existing = await boxFindFolder(fetchImpl, token, parentId, name, delay);
  if (existing) return existing;
  const res = await request(fetchImpl, `${BOX_API}/folders`, {
    method: 'POST', headers: boxJson(token), body: JSON.stringify({ name, parent: { id: parentId } }),
  }, { delay });
  if (res.status === 409) {
    const conflict = (await res.json())?.context_info?.conflicts;
    const id = Array.isArray(conflict) ? conflict[0]?.id : conflict?.id;
    if (id) return id;
  }
  if (!res.ok) await fail('box', `Box could not create the folder ${name}`, res);
  return (await res.json()).id;
}

async function boxEnsurePath(fetchImpl, token, remote, delay) {
  let parentId = '0';
  for (const part of remote.split('/')) parentId = await boxEnsureFolder(fetchImpl, token, parentId, part, delay);
  return parentId;
}

async function uploadBoxFileSimple({ fetchImpl, token, folderId, name, filePath, sha1Hex, delay }) {
  const content = await fs.promises.readFile(filePath);
  const form = new FormData();
  form.set('attributes', JSON.stringify({ name, parent: { id: folderId } }));
  form.set('file', new Blob([content]), name);
  const res = await request(fetchImpl, `${BOX_UPLOAD_API}/files/content`, {
    method: 'POST', headers: { ...auth(token), 'Content-MD5': sha1Hex }, body: form,
  }, { delay });
  if (!res.ok) await fail('box', `Box upload failed for ${name}`, res);
  return (await res.json()).entries?.[0];
}

async function uploadBoxFileChunked({ fetchImpl, token, folderId, name, filePath, size, sha1B64, delay }) {
  const open = await request(fetchImpl, `${BOX_UPLOAD_API}/files/upload_sessions`, {
    method: 'POST', headers: boxJson(token), body: JSON.stringify({ folder_id: folderId, file_size: size, file_name: name }),
  }, { delay });
  if (!open.ok) await fail('box', `Box could not start the upload of ${name}`, open);
  const session = await open.json();
  const partSize = Number(session.part_size);
  const endpoints = session.session_endpoints || {};
  if (!partSize || !endpoints.upload_part || !endpoints.commit) throw new ConnectorError('box', 'Box returned an incomplete upload session.', 502);

  const handle = await fs.promises.open(filePath, 'r');
  const parts = [];
  try {
    for (let offset = 0; offset < size; offset += partSize) {
      const end = Math.min(offset + partSize, size) - 1;
      const body = await readSlice(handle, offset, end - offset + 1);
      if (body.length !== end - offset + 1) throw new ConnectorError('box', `${name} changed while it was being uploaded.`, 409);
      const digest = createHash('sha1').update(body).digest('base64');
      const res = await request(fetchImpl, endpoints.upload_part, {
        method: 'PUT',
        headers: { ...auth(token), 'Content-Type': 'application/octet-stream', Digest: `sha=${digest}`, 'Content-Range': `bytes ${offset}-${end}/${size}` },
        body,
      }, { delay });
      if (!res.ok) {
        // Do not leave a half-written session behind.
        if (endpoints.abort) await fetchImpl(endpoints.abort, { method: 'DELETE', headers: auth(token) }).catch(() => {});
        await fail('box', `Box upload failed for ${name}`, res);
      }
      parts.push((await res.json()).part);
    }
  } finally {
    await handle.close();
  }

  for (let attempt = 0; attempt < 30; attempt += 1) {
    const res = await fetchImpl(endpoints.commit, {
      method: 'POST', headers: { ...boxJson(token), Digest: `sha=${sha1B64}` }, body: JSON.stringify({ parts }),
    });
    if (res.status === 202) { await (delay || sleep)(retryDelay(res, 1)); continue; }
    if (!res.ok) await fail('box', `Box could not finish ${name}`, res);
    return (await res.json()).entries?.[0];
  }
  throw new ConnectorError('box', `Box is still processing ${name}; try again later.`, 504);
}

export async function uploadCapsuleToBox(capsuleDir, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const capsuleId = path.basename(capsuleDir);
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const files = listCapsuleFiles(capsuleDir);
  const token = await resolveBoxAccessToken(opts);
  const folderId = await boxEnsurePath(fetchImpl, token, `${folderPath}/${capsuleId}`, opts.delay);
  const simpleLimit = opts.simpleLimit ?? BOX_SIMPLE_LIMIT;

  const filesUploaded = [];
  const sha256Checksums = {};
  for (const name of files) {
    const filePath = path.join(capsuleDir, name);
    const size = fs.statSync(filePath).size;
    const sha1Hex = await hashFile(filePath, 'sha1');
    const sha1B64 = Buffer.from(sha1Hex, 'hex').toString('base64');
    const sha256 = await hashFile(filePath, 'sha256');
    const entry = size <= simpleLimit
      ? await uploadBoxFileSimple({ fetchImpl, token, folderId, name, filePath, sha1Hex, delay: opts.delay })
      : await uploadBoxFileChunked({ fetchImpl, token, folderId, name, filePath, size, sha1B64, delay: opts.delay });
    if (!entry) throw new ConnectorError('box', `Box never confirmed ${name}.`, 502);
    if (Number(entry.size) !== size) throw new ConnectorError('box', `Box size mismatch on ${name}: sent ${size} bytes, Box holds ${entry.size}.`, 502, 'size_mismatch');
    if (!entry.sha1 || entry.sha1.toLowerCase() !== sha1Hex) throw new ConnectorError('box', `Box SHA-1 mismatch on ${name}.`, 502, 'hash_mismatch');
    sha256Checksums[name] = sha256;
    filesUploaded.push({ name, id: entry.id, size, sha256Checksum: sha256, hashChecked: true, verified: true });
  }
  return {
    destination: `box:${folderPath}/${capsuleId}`,
    verified: true,
    mode: 'box-api',
    folderId,
    filesUploaded,
    sha256Checksums,
  };
}

async function boxFolderFiles(fetchImpl, token, folderId, delay) {
  const files = [];
  let offset = 0;
  for (;;) {
    const res = await request(fetchImpl, `${BOX_API}/folders/${folderId}/items?fields=id,name,type,size,sha1&limit=1000&offset=${offset}`, { headers: auth(token) }, { delay });
    if (!res.ok) await fail('box', 'Box folder listing failed', res);
    const page = await res.json();
    files.push(...(page.entries || []).filter(entry => entry.type === 'file'));
    offset += (page.entries || []).length;
    if (!page.entries?.length || offset >= (page.total_count || 0)) return files;
  }
}

async function boxFindPath(fetchImpl, token, remote, delay) {
  let parentId = '0';
  for (const part of remote.split('/')) {
    parentId = await boxFindFolder(fetchImpl, token, parentId, part, delay);
    if (!parentId) return null;
  }
  return parentId;
}

export async function verifyBoxCapsule(capsuleId, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const folderPath = cleanRemotePath(opts.folderPath || opts.path, 'Portabase');
  const token = await resolveBoxAccessToken(opts);
  const folderId = await boxFindPath(fetchImpl, token, `${folderPath}/${capsuleId}`, opts.delay);
  const files = folderId ? await boxFolderFiles(fetchImpl, token, folderId, opts.delay) : [];
  return { verified: files.length > 0, destination: `box:${folderPath}/${capsuleId}`, folderId, fileCount: files.length };
}

export async function downloadCapsuleFromBox(remoteFolder, localDir, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const remote = cleanRemotePath(remoteFolder);
  const token = await resolveBoxAccessToken(opts);
  const folderId = await boxFindPath(fetchImpl, token, remote, opts.delay);
  const files = folderId ? await boxFolderFiles(fetchImpl, token, folderId, opts.delay) : [];
  if (!files.length) throw new ConnectorError('box', `No capsule found at Box folder ${remote}.`, 404);
  fs.mkdirSync(localDir, { recursive: true });
  const names = [];
  for (const file of files) {
    if (file.name !== path.basename(file.name) || file.name.startsWith('.')) throw new ConnectorError('box', `Refusing an unsafe file name in the capsule folder: ${file.name}`, 400);
    const res = await request(fetchImpl, `${BOX_API}/files/${file.id}/content`, { headers: auth(token), redirect: 'follow' }, { delay: opts.delay });
    if (!res.ok || !res.body) await fail('box', `Box download failed for ${file.name}`, res);
    const target = path.join(localDir, file.name);
    await streamToFile(res.body, target);
    if (fs.statSync(target).size !== Number(file.size)) throw new ConnectorError('box', `Downloaded size of ${file.name} does not match Box.`, 502, 'size_mismatch');
    if (file.sha1 && (await hashFile(target, 'sha1')) !== file.sha1.toLowerCase()) throw new ConnectorError('box', `Downloaded ${file.name} does not match Box's SHA-1.`, 502, 'hash_mismatch');
    names.push(file.name);
  }
  return names;
}
