/**
 * Build a Portabase capsule: the whole Supabase project in one .zip (owner 2026-11-24). Runs inside the sealed copier, read-only on the
 * source. Layout of the zip:
 *
 *   README.txt                       what this is and how to restore it
 *   database/backup.sql.gz           the full database as SQL (roles, schema, data, pgmq, triggers/policies/cron), gzip
 *   database/dump-info.json          what the copier's check needs to compare a restore against the source (counts, names, hashes)
 *   storage/index.json               every bucket (with its settings) and every file: bucket, name, size, md5, mime type, zip entry
 *   storage/<bucket>/<path>          each Storage file, at its own path (or storage/_files/<n> when a name cannot be a zip path)
 *   functions/<slug>/...             each Edge Function's source, as `supabase functions download` gives it
 *   functions/index.json             slug and verify-JWT setting per function
 *   project/secret-names.json        the names of the Edge Function secrets (Supabase never gives out their values)
 *   manifest.json                    format, source project, time, and every entry's size and SHA-256 (written last)
 *
 * Also the capsule-backed source for "Capsule, then Destination": a database dump and a Storage reader that serve the capsule's own
 * bytes to the normal copy engine (fanout-copy.mjs), so the destination is filled from the capsule and checked against the source.
 */
import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, mkdtemp, readdir, rm } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { createGunzip, createGzip } from 'node:zlib';
import { createZipWriter, openZipEntry, readZipEntryBuffer, readZipIndex, safeEntryName } from './capsule-zip.mjs';
import { computeFunctionsGrandHash, computeStorageGrandHash } from '../enclave-job/validation-receipt.mjs';
import { runEnclavePgRestoreDrill } from '../enclave-job/pg-restore-drill.mjs';

export const CAPSULE_FORMAT = 'portabase-capsule';
export const CAPSULE_VERSION = 1;
export const CHAIN_ID_RE = /^[0-9a-f]{8}$/;
const fail = code => { throw Object.assign(new Error(code), { code }); };

/** Mint a short 8-char hex lineage chain ID for a new full base capsule. */
export function newChainId() {
  return randomBytes(4).toString('hex');
}

/**
 * The capsule's file name:
 *  - With lineage (default for buildCapsule): <sourceId>-<full|incr>-L<chainId>-<seq3>-YYYYMMDD-HHMMSS.zip
 *  - Without lineage (legacy):                <sourceId>-<full|incr>-YYYYMMDD-HHMMSS.zip
 * Encrypted uploads append `.pbenc`.
 */
export function capsuleName(ref, date = new Date(), { incremental = false, chainId = null, seq = null } = {}) {
  if (!/^[a-z0-9]{20}$/.test(ref || '')) fail('capsule_bad_ref');
  const t = new Date(date).toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
  const kind = incremental ? 'incr' : 'full';
  if (chainId !== null && chainId !== undefined) {
    if (!CHAIN_ID_RE.test(String(chainId))) fail('capsule_bad_chain_id');
    const step = Number.isInteger(seq) && seq >= 0 ? seq : (incremental ? 1 : 0);
    if (step > 999) fail('capsule_bad_seq');
    return `${ref}-${kind}-L${chainId}-${String(step).padStart(3, '0')}-${t}.zip`;
  }
  return `${ref}-${kind}-${t}.zip`;
}

/** Parse a capsule filename (plain `.zip` or encrypted `.zip.pbenc`, with or without folder prefix) into lineage metadata. */
export function parseCapsuleFilename(filename) {
  if (typeof filename !== 'string' || !filename.trim()) return null;
  const base = filename.trim().split('/').pop();
  const encrypted = base.endsWith('.pbenc');
  const zipName = encrypted ? base.slice(0, -'.pbenc'.length) : base;
  const withChain = /^([a-z0-9]{20})-(full|incr)-L([0-9a-f]{8})-(\d{3})-(\d{8}-\d{6})\.zip$/.exec(zipName);
  if (withChain) {
    return {
      sourceRef: withChain[1],
      kind: withChain[2] === 'incr' ? 'incremental' : 'full',
      chainId: withChain[3],
      seq: Number(withChain[4]),
      timestamp: withChain[5],
      encrypted,
      filename: base,
    };
  }
  const legacy = /^([a-z0-9]{20})-(full|incr)-(\d{8}-\d{6})\.zip$/.exec(zipName);
  if (legacy) {
    return {
      sourceRef: legacy[1],
      kind: legacy[2] === 'incr' ? 'incremental' : 'full',
      chainId: null,
      seq: null,
      timestamp: legacy[3],
      encrypted,
      filename: base,
    };
  }
  return null;
}

function cleanLineageRef(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const filename = typeof entry.filename === 'string' && entry.filename.trim() ? entry.filename.trim() : null;
  if (!filename) return null;
  return {
    filename,
    ...(typeof entry.runId === 'string' && entry.runId ? { runId: entry.runId } : {}),
    ...(typeof entry.createdAt === 'string' && entry.createdAt ? { createdAt: entry.createdAt } : {}),
    ...(typeof entry.sha256 === 'string' && /^[0-9a-f]{64}$/.test(entry.sha256) ? { sha256: entry.sha256 } : {}),
  };
}

/** Normalize or mint capsule lineage metadata embedded in manifest.json and README.txt. */
export function normalizeLineage(raw = null, { incremental = false, runId = null } = {}) {
  const isIncr = raw?.kind === 'incremental' || (raw?.kind === undefined && incremental === true);
  const effectiveRunId = (typeof raw?.runId === 'string' && raw.runId) ? raw.runId : (typeof runId === 'string' && runId ? runId : null);
  if (!isIncr) {
    const chainId = raw?.chainId && CHAIN_ID_RE.test(String(raw.chainId)) ? String(raw.chainId) : newChainId();
    return { chainId, kind: 'full', seq: 0, ...(effectiveRunId ? { runId: effectiveRunId } : {}), base: null, parent: null };
  }
  const chainId = raw?.chainId && CHAIN_ID_RE.test(String(raw.chainId)) ? String(raw.chainId) : null;
  const seq = Number.isInteger(raw?.seq) && raw.seq >= 1 && raw.seq <= 999 ? raw.seq : null;
  const base = cleanLineageRef(raw?.base);
  const parent = cleanLineageRef(raw?.parent) || base;
  if (!chainId || seq === null || !base) fail('capsule_bad_lineage');
  return { chainId, kind: 'incremental', seq, ...(effectiveRunId ? { runId: effectiveRunId } : {}), base, parent };
}

/**
 * Resolve the ordered restore chain `[fullBase, incr1, ..., target]` for a target capsule from a storage listing.
 * Accepts an array of filenames or `{ name, ... }` objects.
 */
export function resolveCapsuleChain(items, targetName) {
  const list = Array.isArray(items) ? items : [];
  const nameOf = item => (typeof item === 'string' ? item : String(item?.name || ''));
  const targetParsed = parseCapsuleFilename(targetName);
  if (!targetParsed) return { ok: false, error: 'unrecognized_capsule_name', chainId: null, steps: [] };
  const targetItem = list.find(i => nameOf(i).split('/').pop() === targetParsed.filename) || targetName;
  if (targetParsed.kind === 'full' || !targetParsed.chainId) {
    return { ok: true, kind: targetParsed.kind, chainId: targetParsed.chainId, base: targetItem, steps: [targetItem] };
  }
  const bySeq = new Map();
  for (const item of list) {
    const parsed = parseCapsuleFilename(nameOf(item));
    if (!parsed || parsed.sourceRef !== targetParsed.sourceRef || parsed.chainId !== targetParsed.chainId) continue;
    if (parsed.seq <= targetParsed.seq && !bySeq.has(parsed.seq)) bySeq.set(parsed.seq, { item, parsed });
  }
  if (!bySeq.has(targetParsed.seq)) bySeq.set(targetParsed.seq, { item: targetItem, parsed: targetParsed });
  const missingSeqs = [];
  const steps = [];
  for (let s = 0; s <= targetParsed.seq; s++) {
    const entry = bySeq.get(s);
    if (!entry || (s === 0 && entry.parsed.kind !== 'full')) missingSeqs.push(s);
    else steps.push(entry.item);
  }
  if (missingSeqs.length > 0) {
    return {
      ok: false,
      error: missingSeqs.includes(0) ? 'missing_base_capsule' : 'missing_chain_step',
      chainId: targetParsed.chainId,
      missingSeqs,
      steps,
    };
  }
  return { ok: true, kind: 'incremental', chainId: targetParsed.chainId, base: steps[0], steps };
}

/** Where a Storage file goes in the zip: its own path when that is a safe zip name, else a numbered file. */
export function storageEntryName(object, n, taken) {
  try {
    const name = safeEntryName(`storage/${object.bucket}/${object.name}`);
    if (!taken.has(name) && name !== 'storage/index.json') return name;
  } catch { /* falls through */ }
  return `storage/_files/${String(n).padStart(7, '0')}`;
}

const README = (m) => {
  const lin = m.lineage;
  const lineageBlock = lin
    ? (lin.kind === 'incremental'
      ? `\nLineage: Chain L${lin.chainId} · Incremental #${String(lin.seq).padStart(3, '0')}${lin.runId ? ` (run ${lin.runId})` : ''}\n`
        + `  Base full capsule:   ${lin.base?.filename || '(unknown)'}${lin.base?.runId ? ` (run ${lin.base.runId})` : ''}\n`
        + `  Parent capsule:      ${lin.parent?.filename || '(unknown)'}${lin.parent?.runId ? ` (run ${lin.parent.runId})` : ''}\n`
        + `  Restore order:       1. Restore the base full capsule first, then apply incrementals #001..#${String(lin.seq).padStart(3, '0')} in sequence.\n`
      : `\nLineage: Chain L${lin.chainId} · Full Base #000${lin.runId ? ` (run ${lin.runId})` : ''}\n`
        + `  Self-contained full backup. Any later incrementals sharing L${lin.chainId} depend on this base capsule.\n`)
    : '';
  return `Portabase capsule
=================

A ${lin?.kind === 'incremental' ? 'incremental' : 'full'} backup of the Supabase project ${m.source.ref}, made ${m.createdAt} by Portabase's sealed copier.${lineageBlock}
  database/backup.sql.gz      the database as SQL (gzip). Restore with:  gunzip -c database/backup.sql.gz | psql "<connection string>"
                              into a NEW, empty Supabase project, or let Portabase restore it ("Capsule, then Destination").
  storage/                    every Storage file at <bucket>/<path>; storage/index.json lists buckets (with their settings) and files.
  functions/                  every Edge Function's source; deploy one with:  supabase functions deploy <slug>
  project/secret-names.json   the Edge Function secret NAMES (Supabase never gives out the values: set them again).
  manifest.json               every file in this zip with its size, SHA-256, and lineage metadata.

This zip was stored in your cloud storage ENCRYPTED, as <name>.zip.pbenc (AES-256-GCM, key from the capsule password you chose).
To open such a file: node open-capsule.mjs <name>.zip.pbenc <name>.zip   (from Portabase's utility/ folder; Node 18+, nothing to install).
It asks for the capsule password. Without that password nobody can open the capsule, including Portabase.

${m.counts.tables ?? 'The'} database, ${m.counts.files} Storage file(s) in ${m.counts.buckets} bucket(s), ${m.counts.functions} Edge Function(s).
`;
};

/** SHA-256 + byte count of what passes through, unchanged. */
function tap() {
  const hash = createHash('sha256');
  let bytes = 0;
  const stream = new Transform({ transform(chunk, _e, done) { hash.update(chunk); bytes += chunk.length; done(null, chunk); } });
  return { stream, result: () => ({ bytes, sha256: hash.digest('hex') }) };
}

async function walkFiles(dir) {
  const out = [];
  const go = async at => {
    let entries;
    try { entries = await readdir(at, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = join(at, e.name);
      if (e.isDirectory()) await go(p);
      else if (e.isFile()) out.push(relative(dir, p).split('\\').join('/'));
    }
  };
  await go(dir);
  return out.sort();
}

/**
 * Build the capsule in a private folder under stageDir. Returns { path, name, bytes, sha256, entries, manifest, cleanup() }.
 *
 *   source:     { dbUrl, ref }
 *   storage:    a Storage reader (fanout-storage createStorageReader) or null for no files
 *   functions:  { list: () => [{ slug, verifyJwt }], download: (slug, dir) => writes dir/supabase/functions/... } or null
 *   secretNames: () => [names] or null
 *   deps:       { dumpDatabase, stageStorage }  (the copy engine's own: same dump, same staging)
 */
export async function buildCapsule({ source, storage = null, functions = null, secretNames = null, stageDir, options = {}, deps, now = new Date(), onPhase = null }) {
  const step = phase => { if (onPhase) try { onPhase(phase); } catch { /* best effort */ } };
  await mkdir(stageDir, { recursive: true, mode: 0o700 });
  const work = await mkdtemp(join(stageDir, 'capsule-'));
  const cleanup = () => rm(work, { recursive: true, force: true }).catch(() => {});
  try {
    const createdAt = new Date(now).toISOString();
    // 1. Database: the copy engine's own dump (read-only), hashed as SQL, stored gzip.
    step('capsule_dump');
    const sqlTap = tap();
    const gzPath = join(work, 'backup.sql.gz');
    const piping = pipeline(sqlTap.stream, createGzip({ level: 6 }), createWriteStream(gzPath, { flags: 'wx', mode: 0o600 }));
    piping.catch(() => {});
    const dumped = await deps.dumpDatabase(source.dbUrl, sqlTap.stream, { excludeTables: options.excludeTables || [], excludeTableData: options.excludeTableData || [],
      dumpMode: options.dumpMode || 'full', workDir: work });
    await piping;
    const sql = sqlTap.result();

    // 1b. Pre-package Postgres 17 dump validation (owner directive 2026-12-26):
    // Validate the SQL dump inside an ephemeral in-enclave Postgres 17 instance BEFORE
    // packaging it into the capsule zip or uploading a single byte. Fails closed on error.
    let restoreDrill = null;
    if (options.restoreDrill === true) {
      step('capsule_pg_validate');
      const drillRunner = deps?.runRestoreDrill || runEnclavePgRestoreDrill;
      restoreDrill = await drillRunner({
        sqlGzPath: gzPath,
        sqlBytes: sql.bytes,
        sourceTableCounts: options.sourceTableCounts || null,
        stageDir,
        note: options.note || (() => {}),
      });
      if (restoreDrill?.status === 'failed') fail('capsule_restore_drill_failed');
    }

    // 2. Storage: the copy engine's own staging (every file downloaded and md5'd, index.json written).
    step('capsule_storage');
    let index = { schemaVersion: 1, buckets: [], objects: [] };
    const storageDir = join(work, 'storage');
    if (storage) {
      const staged = await deps.stageStorage({ reader: storage, storageDir, copiers: options.copiers || 8, excludeBuckets: options.excludeBuckets || [],
        excludeObjects: options.excludeObjects || [], previous: null, retry: options.retry || {}, onObject: options.onObject });
      index = staged.index;
    }

    // 3. Edge Functions: each one's source, as the Supabase CLI downloads it.
    step('capsule_functions');
    const fnList = functions ? await functions.list() : [];
    const fnDir = join(work, 'functions');
    const fnFiles = [];
    for (const fn of fnList) {
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(fn.slug)) fail('capsule_bad_function');
      const dir = join(fnDir, fn.slug);
      await mkdir(dir, { recursive: true });
      await functions.download(fn.slug, dir);
      const root = join(dir, 'supabase', 'functions');
      const files = await walkFiles(root);
      if (!files.length) fail('functions_download_empty');
      for (const f of files) fnFiles.push({ entry: safeEntryName(`functions/${fn.slug}/${f}`), path: join(root, f) });
    }
    const names = secretNames ? await secretNames() : [];

    // 4. The zip: README first, manifest last.
    step('capsule_zip');
    const isIncremental = options.lineage?.kind === 'incremental' || (options.lineage?.kind === undefined && (options.incremental === true || options.onlyChanged === true) && Boolean(options.lineage?.base));
    const lineage = normalizeLineage(options.lineage || null, { incremental: isIncremental, runId: options.runId || null });
    const name = capsuleName(source.ref, now, { incremental: lineage.kind === 'incremental', chainId: lineage.chainId, seq: lineage.seq });
    const zipPath = join(work, name);
    const zip = await createZipWriter(zipPath, { now });
    const entries = [];
    const add = async (entry, how) => { const r = await how; entries.push({ name: r.name, size: r.size, sha256: r.sha256 }); return r; };
    const counts = { buckets: index.buckets.length, files: index.objects.length, functions: fnList.length, secrets: names.length, databaseBytes: sql.bytes,
      storageBytes: index.objects.reduce((sum, o) => sum + (Number.isSafeInteger(o.size) ? o.size : 0), 0) };
    const draft = { format: CAPSULE_FORMAT, version: CAPSULE_VERSION, createdAt, source: { ref: source.ref }, lineage, counts };
    await add('README.txt', zip.addBuffer('README.txt', Buffer.from(README(draft))));
    await add('database/backup.sql.gz', zip.addFile('database/backup.sql.gz', gzPath));
    await add('database/dump-info.json', zip.addBuffer('database/dump-info.json', Buffer.from(JSON.stringify({ sql, dumpMode: options.dumpMode || 'full', info: dumped ?? null }))));
    const taken = new Set();
    const objects = [];
    const storageValidationObjects = [];
    // Daily/frequent manifest deduplication (owner 2026-12-26): when a previous manifest is supplied,
    // unchanged objects matching bucket+name+size+md5 are recorded in storage/index.json with `reusedFrom`
    // so every daily backup carries a complete project manifest for full reassembly without re-storing identical blobs.
    const prevByKey = new Map();
    const prevCapsuleName = options.previousManifest?.capsuleName || null;
    for (const prev of options.previousManifest?.objects || []) {
      if (prev?.bucket && prev?.name && prev?.sha256) {
        prevByKey.set(`${prev.bucket}/${prev.name}`, prev);
      }
    }
    let n = 0;
    let reusedCount = 0;
    for (const object of index.objects) {
      n++;
      const key = `${object.bucket}/${object.name}`;
      const prev = prevByKey.get(key);
      const unchanged = Boolean(
        prev
        && prevCapsuleName
        && Number.isSafeInteger(object.size) && prev.size === object.size
        && ((object.md5 && prev.md5 && object.md5 === prev.md5) || (object.sha256 && prev.sha256 && object.sha256 === prev.sha256))
      );
      if (unchanged && !object.file) {
        reusedCount++;
        const sentAt = object.sentAt || object.updatedAt || prev.sentAt || createdAt;
        objects.push({
          bucket: object.bucket, name: object.name, size: prev.size, mimetype: object.mimetype ?? prev.mimetype ?? null,
          md5: prev.md5 ?? null, sha256: prev.sha256, sentAt, reusedFrom: prev.reusedFrom || prevCapsuleName, entry: null,
        });
        storageValidationObjects.push({
          bucket: object.bucket, name: object.name, size: prev.size, present: true, sentAt, sha256: prev.sha256, md5: prev.md5 ?? null,
        });
        continue;
      }
      if (!object.file) fail('capsule_storage_incomplete');
      const entry = storageEntryName(object, n, taken);
      taken.add(entry);
      const added = await add(entry, zip.addFile(entry, join(storageDir, object.file)));
      const { file: _f, ...rest } = object;
      const sentAt = object.sentAt || object.updatedAt || object.lastModified || object.createdAt || createdAt;
      objects.push({ ...rest, entry, sentAt, sha256: added.sha256 });
      storageValidationObjects.push({
        bucket: object.bucket,
        name: object.name,
        size: added.size,
        present: true,
        sentAt,
        sha256: added.sha256,
        md5: object.md5 || null,
      });
    }
    const storageIndex = { schemaVersion: 1, manifestAt: createdAt, reusedCount, buckets: index.buckets, objects };
    await add('storage/index.json', zip.addBuffer('storage/index.json', Buffer.from(JSON.stringify(storageIndex))));
    const fnFilesBySlug = new Map(fnList.map(fn => [fn.slug, []]));
    for (const f of fnFiles) {
      const added = await add(f.entry, zip.addFile(f.entry, f.path));
      const parts = f.entry.split('/');
      const slug = parts[1];
      const rel = parts.slice(2).join('/');
      if (fnFilesBySlug.has(slug)) fnFilesBySlug.get(slug).push({ path: rel, bytes: added.size, sha256: added.sha256 });
    }
    const fnValidation = computeFunctionsGrandHash(
      fnList.map(fn => ({ slug: fn.slug, verifyJwt: fn.verifyJwt === true, files: fnFilesBySlug.get(fn.slug) || [] }))
    );
    const storageValidation = computeStorageGrandHash(storageValidationObjects);
    await add('functions/index.json', zip.addBuffer('functions/index.json', Buffer.from(JSON.stringify(fnList.map(fn => ({ slug: fn.slug, verifyJwt: fn.verifyJwt === true }))))));
    await add('project/secret-names.json', zip.addBuffer('project/secret-names.json', Buffer.from(JSON.stringify([...names].sort()))));
    const validation = {
      sqlSha256: sql.sha256,
      sqlBytes: sql.bytes,
      ...(restoreDrill ? { restoreDrill } : {}),
      functions: fnValidation,
      storage: storageValidation,
    };
    const manifest = { ...draft, database: { entry: 'database/backup.sql.gz', sqlBytes: sql.bytes, sqlSha256: sql.sha256, compression: 'gzip' }, validation, entries };
    await zip.addBuffer('manifest.json', Buffer.from(JSON.stringify(manifest, null, 1)));
    const closed = await zip.close();
    // The staged pieces are no longer needed: only the zip stays until the upload and the check are done.
    await Promise.all([rm(gzPath, { force: true }), rm(storageDir, { recursive: true, force: true }), rm(fnDir, { recursive: true, force: true })]);
    return { path: zipPath, name, bytes: closed.bytes, sha256: closed.sha256, entries: closed.entries, manifest, lineage, ...(restoreDrill ? { restoreDrill } : {}), cleanup };
  } catch (error) { await cleanup(); throw error; }
}

/**
 * Check a capsule file against its own manifest: every listed entry present with the same size and SHA-256 (streamed), nothing extra.
 * Returns { entries, bytes }. Throws capsule_check_mismatch.
 */
export async function checkCapsule(path) {
  const index = await readZipIndex(path);
  const byName = new Map(index.map(e => [e.name, e]));
  const manifestEntry = byName.get('manifest.json') || fail('capsule_no_manifest');
  const manifest = JSON.parse((await readZipEntryBuffer(path, manifestEntry)).toString('utf8'));
  if (manifest?.format !== CAPSULE_FORMAT || manifest.version !== CAPSULE_VERSION || !Array.isArray(manifest.entries)) fail('capsule_not_portabase');
  if (manifest.entries.length + 1 !== index.length) fail('capsule_check_mismatch');
  let bytes = 0;
  for (const want of manifest.entries) {
    const got = byName.get(want.name);
    if (!got || got.size !== want.size) fail('capsule_check_mismatch');
    const hash = createHash('sha256');
    for await (const chunk of await openZipEntry(path, got)) hash.update(chunk);
    if (hash.digest('hex') !== want.sha256) fail('capsule_check_mismatch');
    bytes += got.size;
  }
  return { entries: manifest.entries.length, bytes, manifest };
}

/** Read the capsule's storage index and dump info (for restoring from it). */
export async function openCapsule(path) {
  const index = await readZipIndex(path);
  const byName = new Map(index.map(e => [e.name, e]));
  const json = async name => JSON.parse((await readZipEntryBuffer(path, byName.get(name) || fail('capsule_check_mismatch'))).toString('utf8'));
  return { byName, manifest: await json('manifest.json'), storage: await json('storage/index.json'), dumpInfo: await json('database/dump-info.json'),
    functions: await json('functions/index.json') };
}

/**
 * The copy engine's dumpDatabase, served from the capsule: the stored SQL (gunzipped) is written to `out`, checked against the SHA-256 the
 * capsule recorded, and the stored dump info is returned (so the engine's check compares exactly as for a live dump).
 */
export function capsuleDump(path, opened) {
  return async (_dbUrl, out) => {
    const entry = opened.byName.get('database/backup.sql.gz') || fail('capsule_check_mismatch');
    const check = tap();
    await pipeline(await openZipEntry(path, entry), createGunzip(), check.stream, out);
    const got = check.result();
    if (got.sha256 !== opened.dumpInfo?.sql?.sha256 || got.bytes !== opened.dumpInfo?.sql?.bytes) fail('capsule_check_mismatch');
    return opened.dumpInfo.info ?? {};
  };
}

/** A Storage reader (same shape as createStorageReader) whose buckets, listing and files come from the capsule. */
export function capsuleStorageReader(path, opened) {
  const { storage, byName } = opened;
  return Object.freeze({
    async listBuckets() { return storage.buckets.map(b => ({ ...b })); },
    async listObjects(bucketId) {
      return storage.objects.filter(o => o.bucket === bucketId).map(o => ({ bucket: o.bucket, name: o.name, size: o.size, mimetype: o.mimetype ?? null,
        eTag: o.md5 ? `"${o.md5}"` : (o.listedEtag ?? null), updatedAt: null }));
    },
    async download(object, toPath) {
      const meta = storage.objects.find(o => o.bucket === object.bucket && o.name === object.name) || fail('capsule_check_mismatch');
      const entry = byName.get(meta.entry) || fail('capsule_check_mismatch');
      const hash = createHash('md5');
      let size = 0;
      const md5 = new Transform({ transform(c, _e, done) { hash.update(c); size += c.length; done(null, c); } });
      await pipeline(await openZipEntry(path, entry), md5, createWriteStream(toPath, { flags: 'w', mode: 0o600 }));
      return { size, md5: hash.digest('hex') };
    },
  });
}

/** Edge Functions from the capsule, laid out as `supabase functions download` would (for `supabase functions deploy`). */
export async function extractFunction(path, opened, slug, dir) {
  const prefix = `functions/${slug}/`;
  const names = [...opened.byName.keys()].filter(n => n.startsWith(prefix));
  if (!names.length) fail('functions_download_empty');
  for (const name of names) {
    const out = join(dir, 'supabase', 'functions', ...name.slice(prefix.length).split('/'));
    await mkdir(join(out, '..'), { recursive: true });
    await pipeline(await openZipEntry(path, opened.byName.get(name)), createWriteStream(out, { mode: 0o600 }));
  }
}

/**
 * Re-validates every Edge Function (all file bytes + entrypoints + verifyJwt), every Storage object
 * (name, physical byte size, presence, date sent, and SHA-256), and the database SQL SHA-256 directly
 * out of a verified capsule zip archive. Used to populate the Validation Bill of Lading.
 */
export async function verifyCapsuleContents(path, opened) {
  // 1. Re-hash database SQL stream (gunzipped)
  const dbEntry = opened.byName.get('database/backup.sql.gz') || fail('capsule_check_mismatch');
  const dbHash = createHash('sha256');
  let dbBytes = 0;
  const gunzip = createGunzip();
  const dbStream = await openZipEntry(path, dbEntry);
  dbStream.pipe(gunzip);
  for await (const chunk of gunzip) {
    dbHash.update(chunk);
    dbBytes += chunk.length;
  }
  const verifiedSqlSha256 = dbHash.digest('hex');

  // 2. Re-hash all Edge Functions from the verified capsule zip
  const fnMetaList = Array.isArray(opened.functions) ? opened.functions : [];
  const fnEntriesForHash = [];
  for (const fn of fnMetaList) {
    const prefix = `functions/${fn.slug}/`;
    const names = [...opened.byName.keys()].filter(n => n.startsWith(prefix)).sort();
    const files = [];
    for (const name of names) {
      const zEntry = opened.byName.get(name);
      const h = createHash('sha256');
      let sz = 0;
      for await (const chunk of await openZipEntry(path, zEntry)) { h.update(chunk); sz += chunk.length; }
      files.push({ path: name.slice(prefix.length), bytes: sz, sha256: h.digest('hex') });
    }
    fnEntriesForHash.push({ slug: fn.slug, verifyJwt: fn.verifyJwt === true, files });
  }
  const verifiedFunctions = computeFunctionsGrandHash(fnEntriesForHash);

  // 3. Validate every Storage object's name, physical byte size, presence, date sent, and SHA-256
  const rawObjects = Array.isArray(opened.storage?.objects) ? opened.storage.objects : [];
  const verifiedObjects = [];
  for (const obj of rawObjects) {
    if (!obj.entry && obj.reusedFrom && obj.sha256) {
      verifiedObjects.push({
        bucket: obj.bucket,
        name: obj.name,
        size: Number.isSafeInteger(obj.size) ? obj.size : 0,
        present: true,
        sentAt: obj.sentAt || obj.updatedAt || obj.createdAt || '',
        sha256: obj.sha256,
      });
      continue;
    }
    const zEntry = opened.byName.get(obj.entry);
    if (!zEntry) {
      verifiedObjects.push({
        bucket: obj.bucket, name: obj.name, size: obj.size ?? 0, present: false,
        sentAt: obj.sentAt || obj.updatedAt || obj.createdAt || '', sha256: '',
      });
      continue;
    }
    const h = createHash('sha256');
    let physBytes = 0;
    for await (const chunk of await openZipEntry(path, zEntry)) { h.update(chunk); physBytes += chunk.length; }
    const digest = h.digest('hex');
    const sizeMatches = !Number.isSafeInteger(obj.size) || physBytes === obj.size;
    verifiedObjects.push({
      bucket: obj.bucket,
      name: obj.name,
      size: physBytes,
      present: sizeMatches,
      sentAt: obj.sentAt || obj.updatedAt || obj.createdAt || '',
      sha256: digest,
    });
  }
  const verifiedStorage = computeStorageGrandHash(verifiedObjects);

  return {
    sql: { bytes: dbBytes, sha256: verifiedSqlSha256 },
    functions: verifiedFunctions,
    storage: verifiedStorage,
  };
}

/** Extract `database/backup.sql.gz` from an opened capsule zip to `outPath` (for the in-enclave Postgres 17 restore drill). */
export async function extractCapsuleSqlGz(path, opened, outPath) {
  const entry = opened.byName.get('database/backup.sql.gz') || fail('capsule_check_mismatch');
  await pipeline(await openZipEntry(path, entry), createWriteStream(outPath, { flags: 'w', mode: 0o600 }));
  return outPath;
}

