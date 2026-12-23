/**
 * One tar archive per copy: the standard Postgres backup file plus every
 * staged Storage object, each under a numbered opaque name. Object names
 * and bucket ids live only inside storage/index.json, never in tar paths,
 * so an odd object name can never become an unpack path.
 *
 *   archive.json            { schemaVersion, backup: { size, sha256 } }
 *   backup.sql              single plain-SQL pg_dump output
 *   storage/index.json      buckets + objects (with md5) + which are inside
 *   storage/objects/000001  object bytes
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import * as tar from 'tar';
import { assertStagePath } from './md5-fanout.mjs';

export const ARCHIVE_ENTRIES = Object.freeze(['archive.json', 'backup.sql', 'storage']);
const ALLOWED_PATH = /^(?:archive\.json|backup\.sql|storage\/?|storage\/index\.json|storage\/objects\/?|storage\/objects\/\d{6,9})$/;

const fail = code => { throw Object.assign(new Error(code), { code }); };

export function objectFileName(n) {
  if (!Number.isSafeInteger(n) || n < 1 || n > 999_999_999) fail('invalid_object_number');
  return `objects/${String(n).padStart(6, '0')}`;
}

export async function fileDigests(path) {
  const sha256 = createHash('sha256'), md5 = createHash('md5');
  let size = 0;
  for await (const block of createReadStream(path)) { sha256.update(block); md5.update(block); size += block.length; }
  return { size, sha256: sha256.digest('hex'), md5: md5.digest('hex') };
}

/** Write a tar of `root` (which must hold backup.sql + storage/) to `archivePath`. */
export async function packArchive(root, archivePath) {
  assertStagePath(root); assertStagePath(archivePath);
  const backup = await fileDigests(join(root, 'backup.sql'));
  await stat(join(root, 'storage', 'index.json'));
  await writeFile(join(root, 'archive.json'), `${JSON.stringify({ schemaVersion: 1, backup: { size: backup.size, sha256: backup.sha256 } })}\n`, { mode: 0o600 });
  await tar.c({ cwd: root, file: archivePath, portable: true, mode: 0o600 }, ARCHIVE_ENTRIES);
  return { backup };
}

/** Unpack only the expected layout; refuse links, devices and unexpected paths. */
export async function unpackArchive(archivePath, outDir) {
  assertStagePath(archivePath); assertStagePath(outDir);
  await mkdir(outDir, { recursive: true, mode: 0o700 });
  let refused = 0;
  await tar.x({
    file: archivePath, cwd: outDir, strict: true, preservePaths: false, preserveOwner: false,
    filter: (path, entry) => {
      const ok = ALLOWED_PATH.test(path) && (entry.type === 'File' || entry.type === 'Directory');
      if (!ok) refused++;
      return ok;
    },
  });
  if (refused) fail('archive_unexpected_entry');
  const meta = JSON.parse(await readFile(join(outDir, 'archive.json'), 'utf8'));
  const backup = await fileDigests(join(outDir, 'backup.sql'));
  if (meta?.schemaVersion !== 1 || backup.size !== meta.backup?.size || backup.sha256 !== meta.backup?.sha256) fail('backup_digest_mismatch');
  const index = JSON.parse(await readFile(join(outDir, 'storage', 'index.json'), 'utf8'));
  return { backupPath: join(outDir, 'backup.sql'), storageDir: join(outDir, 'storage'), index, backup };
}
