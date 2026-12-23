/**
 * Portabase — customer vault object access.
 *
 * Two things live in the customer's vault next to the capsules:
 *
 *  1. the encrypted storage-skip sidecar (one small file per project), and
 *  2. the capsules themselves — a restore needs the capsules a new capsule
 *     references in order to re-assemble the complete storage layer.
 *
 * This module is the only place that knows how each vault provider is
 * addressed. It follows the same provider matrix as the capsule upload in
 * utility/portabase.mjs: local, aws (S3), dropbox, google-drive, rclone.
 *
 * Nothing here ever prints a token, a passphrase or a provider answer.
 *
 * @module vault-store
 * @license MIT
 */

import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { refuseSplitCapsule } from './capsule-parts.mjs';
import { basename, dirname, join, resolve } from 'node:path';
import {
  resolveDropboxAccessToken,
  resolveGoogleDriveAccessToken,
} from './cloud-storage-connectors.mjs';

/** Folder inside the customer's vault that holds Portabase sidecars. */
export const VAULT_SIDECAR_PREFIX = 'portabase/storage-skip';

/** Files that make up an encrypted capsule directory. */
export const CAPSULE_FILE_NAMES = Object.freeze([
  'capsule.pbase',
  'capsule.json',
  'checksums.sha256',
  'RECOVER.txt',
  'TRIAL-REPORT.html',
]);

/** Default deadline for a single vault call. */
const VAULT_CALL_TIMEOUT_MS = 30_000;

/** Deadline for pulling a whole capsule (multi-GB) out of the vault. */
const VAULT_CAPSULE_TIMEOUT_MS = 6 * 60 * 60 * 1000;

export class VaultError extends Error {
  constructor(message, code = 'vault_error') {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

/**
 * Whether a provider is used through its native API (the Dropbox / Google
 * Drive HTTP APIs) or through rclone.
 *
 * This mirrors the dispatch in utility/portabase.mjs `transferCapsule`: the
 * native API is only used when the provider asks for it explicitly or when an
 * access/refresh token is configured. Otherwise the capsules live behind an
 * rclone remote, and the vault must be addressed the same way.
 *
 * @param {object} provider
 * @returns {boolean}
 */
export function usesNativeProviderApi(provider = {}) {
  if (provider.mode === 'api') return true;
  if (provider.type === 'dropbox') {
    return Boolean(provider.accessToken || provider.refreshToken
      || process.env.DROPBOX_ACCESS_TOKEN || process.env.DROPBOX_REFRESH_TOKEN);
  }
  return Boolean(provider.accessToken || provider.refreshToken
    || process.env.GOOGLE_DRIVE_ACCESS_TOKEN || process.env.GOOGLE_DRIVE_REFRESH_TOKEN);
}

/**
 * The root of the customer's vault for a given config.
 *
 * The address must be the place the capsules are actually written to, so this
 * follows the same provider rules as `transferCapsule` / `providerRemote`:
 *
 * - local: the vault folder (or the capsule folder for Local Starter).
 * - aws: the S3 prefix.
 * - dropbox / google-drive: the native API folder, or the rclone remote when
 *   the provider is not in API mode.
 * - rclone: `<remote>:<path>`.
 *
 * @param {object} config
 * @returns {{ type: string, root: string }}
 */
export function vaultRoot(config = {}) {
  const provider = config.provider || {};
  switch (provider.type) {
    case 'local':
      return {
        type: 'local',
        root: resolve(provider.path || config.backupDirectory || '.'),
      };
    case 'aws': {
      if (!provider.bucket) throw new VaultError('AWS provider requires bucket.', 'vault_bucket_missing');
      const prefix = String(provider.prefix || '').replace(/^\/+|\/+$/g, '');
      return { type: 'aws', root: `s3://${provider.bucket}${prefix ? `/${prefix}` : ''}` };
    }
    case 'dropbox': {
      if (usesNativeProviderApi(provider)) {
        const rawFolder = provider.folderPath || provider.path || '/Portabase';
        return { type: 'dropbox', root: rawFolder.startsWith('/') ? rawFolder : `/${rawFolder}` };
      }
      const folder = String(provider.path || '/Portabase').replace(/^\/+|\/+$/g, '');
      return { type: 'rclone', root: `dropbox:${folder}` };
    }
    case 'google-drive':
    case 'gdrive': {
      if (usesNativeProviderApi(provider)) {
        const rawFolder = provider.folderPath || provider.folderName || provider.path || 'Portabase';
        return { type: 'google-drive', root: rawFolder.replace(/^\/+/, '') };
      }
      const remote = provider.remote || 'gdrive';
      const folder = String(provider.path || '/Portabase').replace(/^\/+|\/+$/g, '');
      return { type: 'rclone', root: `${remote}:${folder}` };
    }
    case 'rclone': {
      const remote = provider.remote || 'gdrive';
      if (!remote) throw new VaultError('Rclone provider requires remote.', 'vault_remote_missing');
      const folder = String(provider.path || '/Portabase').replace(/^\/+|\/+$/g, '');
      return { type: 'rclone', root: `${remote}:${folder}` };
    }
    default:
      throw new VaultError(`Unsupported vault provider: ${provider.type}`, 'vault_provider_unsupported');
  }
}

/**
 * Run an external CLI tool with a hard deadline.
 *
 * The output is collected as bytes so a binary object can be read back
 * without corruption; `stdout` is the utf8 view of the same bytes.
 *
 * @param {string} tool
 * @param {string[]} args
 * @param {{ timeoutMs?: number }} [options]
 * @returns {Promise<{ status: number, stdout: string, stdoutBytes: Buffer, stderr: string }>}
 */
export function runTool(tool, args, { timeoutMs = VAULT_CALL_TIMEOUT_MS } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(tool, args, { windowsHide: true });
    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rejectPromise(new VaultError(`Vault command timed out: ${tool}`, 'vault_timeout'));
    }, timeoutMs);
    child.stdout?.on('data', chunk => { stdoutChunks.push(chunk); stdoutBytes += chunk.length; });
    child.stderr?.on('data', chunk => { stderrChunks.push(chunk); });
    child.on('error', () => {
      clearTimeout(timer);
      rejectPromise(new VaultError(`Vault command failed to start: ${tool}`, 'vault_tool_missing'));
    });
    child.on('close', status => {
      clearTimeout(timer);
      const stdoutBytesBuffer = Buffer.concat(stdoutChunks);
      resolvePromise({
        status: status ?? 1,
        stdout: stdoutBytesBuffer.toString('utf8'),
        stdoutBytes: stdoutBytesBuffer,
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
      });
    });
  });
}

/**
 * True when a failed CLI call means "that object is not there", not "the vault
 * could not be reached".
 */
function isMissingObject(stderr = '') {
  return /\b404\b|NoSuchKey|not exist|not found/i.test(stderr);
}

/**
 * Read one object from the customer's vault.
 *
 * By default every CLI failure reads as "no object", which suits a sidecar that
 * is only an optimisation. With `strict`, only a truly missing object returns
 * null and any other failure throws, for callers that must not mistake an
 * unreachable vault for an empty one.
 *
 * @returns {Promise<Buffer|null>} null when the object does not exist
 */
export async function readVaultObject({ config, objectPath, fetchImpl = globalThis.fetch, run = runTool, strict = false } = {}) {
  const provider = config.provider || {};
  const root = vaultRoot(config);
  if (root.type === 'local') {
    const full = join(root.root, objectPath);
    if (!existsSync(full)) return null;
    return readFile(full);
  }
  if (root.type === 'aws') {
    const target = `${root.root}/${objectPath}`;
    const result = await run('aws', ['s3', 'cp', target, '-', '--only-show-errors']);
    if (result.status !== 0) {
      if (!strict || isMissingObject(result.stderr)) return null;
      throw new VaultError('S3 read failed.', 'vault_read_failed');
    }
    return result.stdoutBytes;
  }
  if (root.type === 'rclone') {
    const target = `${root.root}/${objectPath}`;
    const result = await run('rclone', ['cat', target]);
    if (result.status !== 0) {
      if (!strict || isMissingObject(result.stderr)) return null;
      throw new VaultError('Rclone read failed.', 'vault_read_failed');
    }
    return result.stdoutBytes;
  }
  if (root.type === 'dropbox') {
    const token = await resolveDropboxAccessToken({ ...provider, fetchImpl });
    const response = await fetchImpl('https://content.dropboxapi.com/2/files/download', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Dropbox-API-Arg': JSON.stringify({ path: `${root.root}/${objectPath}` }),
      },
    });
    if (response.status === 404 || response.status === 409) return null;
    if (!response.ok) throw new VaultError(`Dropbox read failed (${response.status}).`, 'vault_read_failed');
    return Buffer.from(await response.arrayBuffer());
  }
  if (root.type === 'google-drive') {
    const token = await resolveGoogleDriveAccessToken({ ...provider, fetchImpl });
    const found = await findGoogleDriveFile({ token, fetchImpl, path: `${root.root}/${objectPath}` });
    if (!found) return null;
    const response = await fetchImpl(`https://www.googleapis.com/drive/v3/files/${found.id}?alt=media`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) throw new VaultError(`Google Drive read failed (${response.status}).`, 'vault_read_failed');
    return Buffer.from(await response.arrayBuffer());
  }
  throw new VaultError(`Unsupported vault provider: ${provider.type}`, 'vault_provider_unsupported');
}

/**
 * Write one object into the customer's vault.
 * @returns {Promise<{ destination: string }>}
 */
export async function writeVaultObject({ config, objectPath, bytes, fetchImpl = globalThis.fetch, run = runTool } = {}) {
  const provider = config.provider || {};
  const root = vaultRoot(config);
  if (root.type === 'local') {
    const full = join(root.root, objectPath);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, bytes, { mode: 0o600 });
    return { destination: full };
  }
  if (root.type === 'aws') {
    const target = `${root.root}/${objectPath}`;
    const staging = join(await mkdtemp(join(tmpdir(), 'portabase-vault-')), 'object');
    await writeFile(staging, bytes, { mode: 0o600 });
    const result = await run('aws', ['s3', 'cp', staging, target, '--only-show-errors', '--checksum-algorithm', 'SHA256']);
    if (result.status !== 0) throw new VaultError('S3 write failed.', 'vault_write_failed');
    return { destination: target };
  }
  if (root.type === 'rclone') {
    const staging = join(await mkdtemp(join(tmpdir(), 'portabase-vault-')), 'object');
    await writeFile(staging, bytes, { mode: 0o600 });
    const result = await run('rclone', ['copyto', staging, `${root.root}/${objectPath}`]);
    if (result.status !== 0) throw new VaultError('Rclone write failed.', 'vault_write_failed');
    return { destination: `${root.root}/${objectPath}` };
  }
  if (root.type === 'dropbox') {
    const token = await resolveDropboxAccessToken({ ...provider, fetchImpl });
    const target = `${root.root}/${objectPath}`;
    const response = await fetchImpl('https://content.dropboxapi.com/2/files/upload', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Dropbox-API-Arg': JSON.stringify({ path: target, mode: 'overwrite', autorename: false, mute: true }),
        'Content-Type': 'application/octet-stream',
      },
      body: bytes,
    });
    if (!response.ok) throw new VaultError(`Dropbox write failed (${response.status}).`, 'vault_write_failed');
    return { destination: target };
  }
  if (root.type === 'google-drive') {
    const token = await resolveGoogleDriveAccessToken({ ...provider, fetchImpl });
    const target = `${root.root}/${objectPath}`;
    const name = basename(target);
    const parentPath = dirname(target);
    // Drive addresses files by parent folder id, never by a folder name.
    const parentId = await resolveGoogleDriveFolderId({ token, fetchImpl, path: parentPath, create: true });
    if (!parentId) throw new VaultError('The Google Drive vault folder could not be prepared.', 'vault_write_failed');
    const existing = (await listGoogleDriveChildren({ token, fetchImpl, parentId }))
      .find(child => child.name === name && child.mimeType !== DRIVE_FOLDER_MIME);
    if (existing) {
      // Drive allows duplicate names, so an existing object is updated in place
      // instead of piling up copies that a later read could pick by mistake.
      const updated = await fetchImpl(`https://www.googleapis.com/upload/drive/v3/files/${existing.id}?uploadType=media`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream' },
        body: bytes,
      });
      if (!updated.ok) throw new VaultError(`Google Drive write failed (${updated.status}).`, 'vault_write_failed');
      return { destination: target };
    }
    const boundary = 'portabase-vault-boundary';
    const body = Buffer.concat([
      Buffer.from(`--${boundary}\r\nContent-Type: application/json\r\n\r\n${JSON.stringify({ name, parents: [parentId] })}\r\n`, 'utf8'),
      Buffer.from(`--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`, 'utf8'),
      bytes,
      Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8'),
    ]);
    const response = await fetchImpl('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': `multipart/related; boundary=${boundary}`,
      },
      body,
    });
    if (!response.ok) throw new VaultError(`Google Drive write failed (${response.status}).`, 'vault_write_failed');
    return { destination: target };
  }
  throw new VaultError(`Unsupported vault provider: ${provider.type}`, 'vault_provider_unsupported');
}

/**
 * Delete one object from the customer's vault. A missing object is not an error.
 * @returns {Promise<{ removed: boolean }>}
 */
export async function removeVaultObject({ config, objectPath, fetchImpl = globalThis.fetch, run = runTool } = {}) {
  const provider = config.provider || {};
  const root = vaultRoot(config);
  const target = `${root.root}/${objectPath}`;
  if (root.type === 'local') {
    const full = join(root.root, objectPath);
    if (!existsSync(full)) return { removed: false };
    await rm(full);
    return { removed: true };
  }
  if (root.type === 'aws' || root.type === 'rclone') {
    const result = root.type === 'aws'
      ? await run('aws', ['s3', 'rm', target, '--only-show-errors'])
      : await run('rclone', ['deletefile', target]);
    if (result.status === 0) return { removed: true };
    if (isMissingObject(result.stderr)) return { removed: false };
    throw new VaultError('Vault delete failed.', 'vault_delete_failed');
  }
  if (root.type === 'dropbox') {
    const token = await resolveDropboxAccessToken({ ...provider, fetchImpl });
    const response = await fetchImpl('https://api.dropboxapi.com/2/files/delete_v2', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: target }),
    });
    if (response.status === 404 || response.status === 409) return { removed: false };
    if (!response.ok) throw new VaultError(`Dropbox delete failed (${response.status}).`, 'vault_delete_failed');
    return { removed: true };
  }
  if (root.type === 'google-drive') {
    const token = await resolveGoogleDriveAccessToken({ ...provider, fetchImpl });
    const found = await findGoogleDriveFile({ token, fetchImpl, path: target });
    if (!found) return { removed: false };
    const response = await fetchImpl(`https://www.googleapis.com/drive/v3/files/${found.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    });
    if (response.status === 404) return { removed: false };
    if (!response.ok) throw new VaultError(`Google Drive delete failed (${response.status}).`, 'vault_delete_failed');
    return { removed: true };
  }
  throw new VaultError(`Unsupported vault provider: ${provider.type}`, 'vault_provider_unsupported');
}

/**
 * Copy a whole capsule directory out of the customer's vault into a local
 * directory, so the caller can open and decrypt it.
 *
 * @returns {Promise<{ dir: string }>} the local capsule directory
 */
export async function materializeVaultCapsule({
  config, capsuleId, destination = null, fetchImpl = globalThis.fetch, run = runTool,
} = {}) {
  const provider = config.provider || {};
  const root = vaultRoot(config);
  const target = destination || await mkdtemp(join(tmpdir(), 'portabase-vault-capsule-'));
  await mkdir(target, { recursive: true });
  if (root.type === 'local') {
    const source = join(root.root, capsuleId);
    if (!existsSync(source)) {
      throw new VaultError(`Capsule ${capsuleId} is not in the vault (${source}).`, 'vault_capsule_missing');
    }
    await cp(source, target, { recursive: true, force: true });
    return { dir: target };
  }
  if (root.type === 'aws') {
    const source = `${root.root}/${capsuleId}`;
    const result = await run('aws', ['s3', 'cp', source, target, '--recursive', '--only-show-errors'], { timeoutMs: VAULT_CAPSULE_TIMEOUT_MS });
    if (result.status !== 0) {
      throw new VaultError(`Capsule ${capsuleId} is not in the vault (${source}).`, 'vault_capsule_missing');
    }
    return { dir: target };
  }
  if (root.type === 'rclone') {
    const source = `${root.root}/${capsuleId}`;
    const result = await run('rclone', ['copy', source, target], { timeoutMs: VAULT_CAPSULE_TIMEOUT_MS });
    if (result.status !== 0) {
      throw new VaultError(`Capsule ${capsuleId} is not in the vault (${source}).`, 'vault_capsule_missing');
    }
    return { dir: target };
  }
  if (root.type === 'dropbox') {
    const token = await resolveDropboxAccessToken({ ...provider, fetchImpl });
    const folder = `${root.root}/${capsuleId}`;
    for (const name of CAPSULE_FILE_NAMES) {
      const response = await fetchImpl('https://content.dropboxapi.com/2/files/download', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Dropbox-API-Arg': JSON.stringify({ path: `${folder}/${name}` }),
        },
      });
      if (response.status === 404 || response.status === 409) continue;
      if (!response.ok) throw new VaultError(`Dropbox read failed (${response.status}).`, 'vault_read_failed');
      await writeFile(join(target, name), Buffer.from(await response.arrayBuffer()), { mode: 0o600 });
    }
    await refuseSplitCapsule(target, await readFile(join(target, 'capsule.json'), 'utf8').then(JSON.parse, () => null)).catch(() => { throw new VaultError(`Capsule ${capsuleId} is stored in parts; reading split capsules from a vault is not supported yet.`, 'vault_split_capsule_unsupported'); });
    if (!existsSync(join(target, 'capsule.pbase'))) {
      throw new VaultError(`Capsule ${capsuleId} is not in the vault (${folder}).`, 'vault_capsule_missing');
    }
    return { dir: target };
  }
  if (root.type === 'google-drive') {
    const token = await resolveGoogleDriveAccessToken({ ...provider, fetchImpl });
    const folder = `${root.root}/${capsuleId}`;
    const files = await listGoogleDriveFolder({ token, fetchImpl, folder });
    for (const file of files) {
      const response = await fetchImpl(`https://www.googleapis.com/drive/v3/files/${file.id}?alt=media`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) throw new VaultError(`Google Drive read failed (${response.status}).`, 'vault_read_failed');
      await writeFile(join(target, file.name), Buffer.from(await response.arrayBuffer()), { mode: 0o600 });
    }
    await refuseSplitCapsule(target, await readFile(join(target, 'capsule.json'), 'utf8').then(JSON.parse, () => null)).catch(() => { throw new VaultError(`Capsule ${capsuleId} is stored in parts; reading split capsules from a vault is not supported yet.`, 'vault_split_capsule_unsupported'); });
    if (!existsSync(join(target, 'capsule.pbase'))) {
      throw new VaultError(`Capsule ${capsuleId} is not in the vault (${folder}).`, 'vault_capsule_missing');
    }
    return { dir: target };
  }
  throw new VaultError(`Unsupported vault provider: ${provider.type}`, 'vault_provider_unsupported');
}

/**
 * List the files of a Google Drive folder by path.
 *
 * Drive has no path addressing: a path must be resolved to folder ids first,
 * and every query must be scoped to the parent folder and to untrashed items.
 * A name-only search is not enough — it happily returns a trashed file, a
 * same-named file in another folder, or (for a folder) the folder itself.
 *
 * @returns {Promise<Array<{ id: string, name: string, mimeType?: string }>>}
 */
async function listGoogleDriveFolder({ token, fetchImpl, folder }) {
  const folderId = await resolveGoogleDriveFolderId({ token, fetchImpl, path: folder });
  if (!folderId) return [];
  const children = await listGoogleDriveChildren({ token, fetchImpl, parentId: folderId });
  return children.filter(child => child.mimeType !== DRIVE_FOLDER_MIME);
}

/**
 * Find one Google Drive file by its full path (last segment is the name).
 *
 * The parent folders are resolved to ids and the file is looked up inside that
 * folder only, so a stale copy of the same name elsewhere in the drive can
 * never be read by mistake.
 *
 * @returns {Promise<{ id: string, name: string, mimeType?: string }|null>}
 */
async function findGoogleDriveFile({ token, fetchImpl, path }) {
  const name = basename(path);
  const parentPath = dirname(path);
  const parentId = await resolveGoogleDriveFolderId({ token, fetchImpl, path: parentPath });
  if (!parentId) return null;
  const children = await listGoogleDriveChildren({ token, fetchImpl, parentId });
  return children.find(child => child.name === name && child.mimeType !== DRIVE_FOLDER_MIME) || null;
}

/** The Drive mime type of a folder. */
const DRIVE_FOLDER_MIME = 'application/vnd.google-apps.folder';

/** Escape a value for a Drive query string. */
function driveQueryEscape(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

/**
 * List the direct children of a Drive folder.
 *
 * @param {object} input
 * @param {string} input.parentId - the folder id
 * @param {string|null} [input.mimeType] - restrict to one mime type
 * @returns {Promise<Array<{ id: string, name: string, mimeType?: string }>>}
 */
async function listGoogleDriveChildren({ token, fetchImpl, parentId, mimeType = null }) {
  const parts = [`'${parentId}' in parents`, 'trashed = false'];
  if (mimeType) parts.push(`mimeType = '${mimeType}'`);
  const response = await fetchImpl(
    `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(parts.join(' and '))}`
    + `&fields=${encodeURIComponent('files(id,name,mimeType)')}&pageSize=1000`,
    { headers: { Authorization: `Bearer ${token}` } },
  );
  if (!response.ok) return [];
  const data = await response.json();
  return Array.isArray(data.files) ? data.files : [];
}

/**
 * Find a Drive folder by name, optionally inside a parent folder.
 * @returns {Promise<{ id: string, name: string }|null>}
 */
async function findGoogleDriveFolder({ token, fetchImpl, name, parentId = null }) {
  const parts = [
    `mimeType = '${DRIVE_FOLDER_MIME}'`,
    `name = '${driveQueryEscape(name)}'`,
    'trashed = false',
  ];
  if (parentId) parts.push(`'${parentId}' in parents`);
  const response = await fetchImpl(
    `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(parts.join(' and '))}`
    + `&fields=${encodeURIComponent('files(id,name)')}`,
    { headers: { Authorization: `Bearer ${token}` } },
  );
  if (!response.ok) return null;
  const data = await response.json();
  return (Array.isArray(data.files) ? data.files[0] : null) || null;
}

/**
 * Create a Drive folder, optionally inside a parent folder.
 * @returns {Promise<{ id: string, name: string }|null>}
 */
async function createGoogleDriveFolder({ token, fetchImpl, name, parentId = null }) {
  const response = await fetchImpl('https://www.googleapis.com/drive/v3/files', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      mimeType: DRIVE_FOLDER_MIME,
      ...(parentId ? { parents: [parentId] } : {}),
    }),
  });
  if (!response.ok) return null;
  const data = await response.json();
  return data?.id ? { id: data.id, name } : null;
}

/**
 * Resolve a `/a/b/c` path to a Drive folder id.
 *
 * The first segment is looked up the same way the capsule upload looks up the
 * root folder (by name, at the top level), the rest is resolved inside its
 * parent. Missing folders are only created when `create` is set.
 *
 * @returns {Promise<string|null>} the folder id, or null when it does not exist
 */
async function resolveGoogleDriveFolderId({ token, fetchImpl, path, create = false }) {
  const parts = String(path || '').split('/').map(part => part.trim()).filter(Boolean);
  if (!parts.length) return null;
  let parentId = null;
  let current = null;
  for (const part of parts) {
    current = await findGoogleDriveFolder({ token, fetchImpl, name: part, parentId });
    if (!current && create) current = await createGoogleDriveFolder({ token, fetchImpl, name: part, parentId });
    if (!current) return null;
    parentId = current.id;
  }
  return current?.id || null;
}

/**
 * List the capsule ids that are currently in the customer's vault.
 *
 * One listing per capture run. The caller checks every holder capsule against
 * this set before it skips anything, so an object whose holder was deleted
 * (by a retention rule, or by hand) is sent again instead of being skipped.
 *
 * A failure is never fatal and never silent: the caller gets `ok: false` and
 * turns the skip off for that run rather than trusting an unverifiable vault.
 *
 * @returns {Promise<{ ok: boolean, ids: string[], reason?: string }>}
 */
export async function listVaultCapsuleIds({ config, fetchImpl = globalThis.fetch, run = runTool } = {}) {
  const provider = config.provider || {};
  let root;
  try {
    root = vaultRoot(config);
  } catch (error) {
    return { ok: false, ids: [], reason: error?.message || 'The vault could not be addressed.' };
  }
  try {
    if (root.type === 'local') {
      const entries = await readdir(root.root, { withFileTypes: true });
      return { ok: true, ids: entries.filter(entry => entry.isDirectory()).map(entry => entry.name) };
    }
    if (root.type === 'aws') {
      // `aws s3 ls` prints each common prefix (capsule folder) as "PRE <name>/".
      const result = await run('aws', ['s3', 'ls', `${root.root}/`]);
      if (result.status !== 0) return { ok: false, ids: [], reason: 'The vault could not be listed.' };
      const ids = result.stdout
        .split('\n')
        .map(line => /^\s*PRE\s+(.+?)\/\s*$/.exec(line)?.[1])
        .filter(Boolean);
      return { ok: true, ids };
    }
    if (root.type === 'rclone') {
      const result = await run('rclone', ['lsf', '--dirs-only', root.root]);
      if (result.status !== 0) return { ok: false, ids: [], reason: 'The vault could not be listed.' };
      // `rclone lsf` prints directories with a trailing slash.
      const ids = result.stdout.split('\n').map(line => line.trim().replace(/\/$/, '')).filter(Boolean);
      return { ok: true, ids };
    }
    if (root.type === 'dropbox') {
      const token = await resolveDropboxAccessToken({ ...provider, fetchImpl });
      const ids = [];
      let cursor = null;
      for (let page = 0; page < 256; page += 1) {
        const response = await fetchImpl(`https://api.dropboxapi.com/2/files/list_folder${cursor ? '/continue' : ''}`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(cursor ? { cursor } : { path: root.root, recursive: false, include_deleted: false }),
        });
        if (!response.ok) return { ok: false, ids: [], reason: 'The vault could not be listed.' };
        const data = await response.json();
        for (const entry of data.entries || []) {
          if (entry['.tag'] === 'folder') ids.push(entry.name);
        }
        if (!data.has_more || !data.cursor) return { ok: true, ids };
        cursor = data.cursor;
      }
      return { ok: true, ids };
    }
    if (root.type === 'google-drive') {
      const token = await resolveGoogleDriveAccessToken({ ...provider, fetchImpl });
      const rootFolderId = await resolveGoogleDriveFolderId({ token, fetchImpl, path: root.root });
      if (!rootFolderId) return { ok: false, ids: [], reason: 'The Google Drive vault folder could not be found.' };
      const folders = await listGoogleDriveChildren({ token, fetchImpl, parentId: rootFolderId, mimeType: DRIVE_FOLDER_MIME });
      return { ok: true, ids: folders.map(folder => folder.name) };
    }
  } catch (error) {
    return { ok: false, ids: [], reason: error?.message || 'The vault could not be listed.' };
  }
  return { ok: false, ids: [], reason: `Unsupported vault provider: ${provider.type}` };
}
