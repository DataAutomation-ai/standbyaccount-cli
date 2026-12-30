/**
 * MD5 fan-out project copy (primary archive mode).
 *
 *   source DB  ── pg_dump ──► backup.sql ─┐
 *   source Storage ── download ──► objects ┴► one tar ─► N byte chunks
 *   chunk md5 first hex char → copier (4/8/16) → parallel transfer
 *   receiver: per-chunk md5, re-send only mismatched → reassemble in order
 *   → whole-archive sha256 + md5 → unpack → psql restore of backup.sql
 *   → routine_fixup (CR routine bodies, EXECUTE grants no wider than source)
 *   → upload objects (fanned out by md5(path)) → per-slot verify/recopy
 *   → final verify (last) → optional locker record
 *
 * Blind by construction: no table-aware inserts. db_verify compares the
 * relation sets and exact per-table row counts (read-only `count(*)` on the
 * source). The only value meant for customers is publicCopyResult():
 * match | fail. Counts (with the counted table names, never row data),
 * timings and error codes go to the private operator log only.
 *
 * Direct run reads everything from the environment (see configFromEnv) and
 * prints only the blind result.
 */
import { spawn } from 'node:child_process';
import { createReadStream, createWriteStream, existsSync } from 'node:fs';
import { appendFile, mkdir, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { validateExcludeBuckets, parseSelectionList } from '../../utility/portabase-core.mjs';
import { excludeTableArgs, parseExcludeTables, pruneExcludedSchema } from './exclude-tables.mjs';
import { createRedactor } from './redact.mjs';
import { postgresChildEnv } from './child-env.mjs';
import { currentDatabaseUrl } from './live-credentials.mjs';
import { assertCleanTargetAllowed, cleanInventorySql, cleanPgmqSql, cleanTargetSql, planTargetClean, replacePlan } from './clean-target.mjs';
import { failureRecord, psqlDiagnostics, statementKindAt } from './diagnostics.mjs';
import { once } from 'node:events';
import { codecStream, DEFAULT_DUMP_COMPRESS, DEFAULT_ZSTD_LEVEL, detectZstd, DUMP_COMPRESS, parseZstdLevel, streamChunks, streamStorage } from './fanout-stream.mjs';
import { createHash } from 'node:crypto';
import { DUMP_PROGRESS_POLL_MS, DUMP_SPANS, dumpBytesPct, orderedProgress } from './dump-progress.mjs';
import { createTransferSampler } from './transfer-sample.mjs';
import { Transform } from 'node:stream';
import { createOwnershipTransform, idempotentRolesSql, OWNER_SKIPPED_MARKER, OWNER_SKIPPED_SQLSTATE } from './ownership.mjs';
import {
  columnsSql, copyInHeader, copyOutSql, parseQueues, PGMQ_INVENTORY_FILTER, PGMQ_META_SQL, PGMQ_SECTION_HEADER,
  PGMQ_VERSION_SQL, queueCreateSql, queueTables, resetSequenceSql,
} from './pgmq.mjs';
import {
  captureExtras, compareExtras, countsOf, destinationInventory, EXTRAS_SECTION_HEADER, extrasSectionBlocks, inventoryOf, migrationsHead, newSkipCounters,
} from './platform-extras.mjs';
import { backupEnd, checkBackupEnd, DUMP_TABLES_SQL, missingTables, openSharedSnapshot, parseBackupEnd, parseDumpTables, snapshotCommands } from './dump-snapshot.mjs';
import { packArchive, unpackArchive } from './fanout-archive.mjs';
import { newFileKey, openSealedFile, sealingStream } from './sealed-file.mjs';
import { APP_SCHEMA_FILTER, fixupRoutines } from './routine-fixup.mjs';
import { createStorageReader, createStorageWriter, preflightStorage, storageDiag, restoreStorage, stageStorage, STORAGE_REASONS, storageReason,
  isExcludedObject, verifyStorage, clearStorage, listIncludedObjects, planStorageSync } from './fanout-storage.mjs';
import { isKeyAuthCode } from '../../utility/supabase-keys.mjs';
import { createGcsLockerBackend, createLocalLockerBackend, createLocker, manifestExpired, recordToLocker, retentionUntil } from './locker.mjs';
import {
  assertStagePath, createDirectoryTransport, DEFAULT_CHUNK_BYTES, DEFAULT_COPIERS, DEFAULT_MAX_ATTEMPTS,
  parseChunkBytes, parseCopierCount, planChunks, publicCopyResult, reassemble, transferChunks,
} from './md5-fanout.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** psql/pg_dump env: minimal base + PG* for this connection (see child-env.mjs; H1/M1). */
export const pgEnv = (dbUrl, extra = {}, env = process.env) => postgresChildEnv(currentDatabaseUrl(dbUrl), extra, env);

/** Same database or same Storage host on both sides is refused: never write to source. */
export function assertDistinctTarget({ source, target }) {
  // URL parse errors carry the input (and any password in it): never let them escape.
  const id = value => { try { const u = new URL(value); return `${u.hostname}:${u.port}${u.pathname}`; } catch { return null; } };
  const host = value => { try { return new URL(value).host; } catch { return null; } };
  const sameDb = source.dbUrl && target.dbUrl && id(source.dbUrl) !== null && id(source.dbUrl) === id(target.dbUrl);
  const sameStorage = source.storageUrl && target.storageUrl && host(source.storageUrl) !== null && host(source.storageUrl) === host(target.storageUrl);
  if (sameDb || sameStorage) fail('target_is_source');
}

/**
 * Run a Postgres client with credentials in PGPASSWORD/PG* env only (never a
 * URL on argv). stderr is never forwarded or kept: it can carry row data or
 * connection details. With `stderrProbe` ({ pattern, code }), stderr is only
 * matched in memory (a bounded rolling window) so a known failure class can
 * get its own bounded code; the text itself is dropped. Errors are fresh
 * objects with a bounded code: spawn errors embed argv and paths.
 */
export function runQuiet(command, args, { env, stdoutPath, captureStdout = false, stderrProbe = null, stderrCounter = null, onStderrLine = null,
  stdin = null } = {}) {
  return new Promise((resolve, reject) => {
    const watchStderr = Boolean(stderrProbe || stderrCounter || onStderrLine);
    const child = spawn(command, args, { env, shell: false, windowsHide: true,
      stdio: [stdin ? 'pipe' : 'ignore', stdoutPath || captureStdout ? 'pipe' : 'ignore', watchStderr ? 'pipe' : 'ignore'] });
    // stdin (a Readable, e.g. the decrypted backup): a reader error (tampered/cut-off block) stops the tool and wins.
    let inputError = null;
    if (stdin) {
      // Kill BEFORE psql can see an end of input: an EOF would let a --single-transaction run send its COMMIT.
      // (pipe() never ends child.stdin when the source errors.) Killed mid-transaction, Postgres rolls back.
      stdin.once('error', error => { inputError = error; child.kill('SIGKILL'); });
      child.stdin.on('error', () => {}); // the tool exiting early closes its stdin; its exit code reports it
      stdin.pipe(child.stdin);
    }
    let piped = Promise.resolve();
    const chunks = [];
    if (stdoutPath) piped = pipeline(child.stdout, createWriteStream(stdoutPath, { flags: 'wx', mode: 0o600 }));
    else if (captureStdout) child.stdout.on('data', chunk => chunks.push(chunk));
    // Only a match flag and a counter survive; stderr text is dropped line by line.
    let partial = '', probed = false;
    const inspect = line => {
      if (stderrProbe && !probed && stderrProbe.pattern.test(line)) probed = true;
      if (stderrCounter && stderrCounter.pattern.test(line)) stderrCounter.count++;
      if (onStderrLine) onStderrLine(line);
    };
    if (watchStderr) {
      child.stderr.on('data', chunk => {
        const lines = `${partial}${chunk}`.split('\n');
        partial = lines.pop().slice(-8192);
        lines.forEach(inspect);
      });
      child.stderr.on('end', () => { if (partial) inspect(partial); partial = ''; });
    }
    // exitCode: the tool's numeric exit status only (null when killed by a signal), kept for diagnostics.
    const toolError = (code, exitCode = null) => Object.assign(new Error(code), { code, exitCode: Number.isInteger(exitCode) ? exitCode : null });
    child.once('error', () => reject(toolError('tool_unavailable')));
    // 'close', not 'exit': exit can come before the last stdout/stderr has been read, and a captured value would then be
    // cut short or empty with no error (a source's pgmq queues were left out of the backup this way).
    child.once('close', code => piped.then(() => inputError ? reject(inputError)
      : code === 0 ? resolve(Buffer.concat(chunks).toString('utf8'))
      : reject(toolError(probed ? stderrProbe.code : 'tool_failed', code)), () => reject(toolError('tool_output_failed', code))));
  });
}

export { idempotentRolesSql } from './ownership.mjs';

/** Same resolution as the engine's tools: PORTABASE_TOOLS_DIR first, then PATH. */
export function psqlCommand(env = process.env) {
  const dir = env.PORTABASE_TOOLS_DIR;
  const name = process.platform === 'win32' ? 'psql.exe' : 'psql';
  if (dir) for (const candidate of [join(dir, name), join(dir, 'postgres', 'bin', name)]) if (existsSync(candidate)) return candidate;
  return 'psql';
}

const readOnly = dbUrl => pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on' });
const PSQL_VALUE = ['--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set', 'ON_ERROR_STOP=1'];
/**
 * What a failed psql run was about, as a fixed word. psql's own text is never kept (it can quote the query, a role or a host);
 * only the first matching class survives, so a bare `tool_failed` can be told apart (diagnostics, 2026-11-18, cp-ba04f308).
 */
const PSQL_FAILURE_CLASSES = Object.freeze([
  ['permission_denied', /permission denied|must be owner|insufficient privilege/i],
  ['auth_failed', /password authentication failed|authentication failed|no pg_hba|role .* does not exist|JWT|SASL/i],
  ['connection_lost', /terminating connection|connection to server|server closed the connection|could not connect|connection refused|connection reset|SSL SYSCALL|EOF detected/i],
  ['timeout', /timeout|timed out|canceling statement/i],
  ['read_only', /read-only transaction/i],
  ['no_such_relation', /does not exist/i],
  ['out_of_memory', /out of memory|memory/i],
  ['too_large', /too large|string buffer|total size/i],
]);
export const classifyPsqlLine = line => PSQL_FAILURE_CLASSES.find(([, re]) => re.test(line))?.[0] || 'other';
const sourceValue = async (dbUrl, sql, snapshot = null) => {
  let klass = null;
  try {
    return (await runQuiet(psqlCommand(), [...PSQL_VALUE, ...snapshotCommands(snapshot), '--command', sql], { env: readOnly(dbUrl), captureStdout: true,
      onStderrLine: line => { if (!klass) klass = classifyPsqlLine(line); } })).trim();
  } catch (error) {
    if (error && typeof error === 'object') error.diag = { exitCode: Number.isInteger(error.exitCode) ? error.exitCode : null, class: klass || 'silent' };
    throw error;
  }
};
/** Read-only single value from the source (exported for the sealed copy: the source's table and bucket lists). */
export const readSourceValue = (dbUrl, sql) => sourceValue(dbUrl, sql);
/**
 * The copier's one write before the copy (owner 2026-11-24, "Auto-Enable Required Database Extensions in Destination"): run the
 * given CREATE EXTENSION statements on the destination, in one psql call that stops at the first error. Only enableExtensionsSql makes sql.
 */
export async function writeTargetExtensions(dbUrl, sql) {
  if (!/^(create extension if not exists "[a-z0-9_-]{1,63}" with schema (public|extensions);\n?)+$/.test(sql)) throw Object.assign(new Error('extensions_enable_failed'), { code: 'extensions_enable_failed' });
  let klass = null;
  try {
    await runQuiet(psqlCommand(), [...PSQL_VALUE, '--single-transaction', '--command', sql], { env: pgEnv(dbUrl), captureStdout: true,
      onStderrLine: line => { if (!klass) klass = classifyPsqlLine(line); } });
  } catch (error) {
    if (error && typeof error === 'object') error.diag = { exitCode: Number.isInteger(error.exitCode) ? error.exitCode : null, class: klass || 'silent' };
    throw error;
  }
}

/**
 * Read pgmq queues from the SOURCE (read-only): meta rows, then each existing
 * q_/a_ table's columns and rows (COPY TO STDOUT into a runner-local file).
 * Returns null when the source has no pgmq extension.
 */
export async function dumpPgmq(dbUrl, workDir, { excludePairs = [], snapshot = null } = {}) {
  if (!await sourceValue(dbUrl, PGMQ_VERSION_SQL, snapshot)) return null;
  let meta;
  try { meta = JSON.parse(await sourceValue(dbUrl, PGMQ_META_SQL, snapshot)); } catch { fail('pgmq_meta_unreadable'); }
  const queues = parseQueues(meta);
  const skip = new Set(excludePairs.filter(([schema]) => schema === 'pgmq').map(([, table]) => table));
  const tables = [];
  for (const queue of queues) {
    for (const table of queueTables(queue)) {
      if (skip.has(table)) continue;
      let columns;
      try { columns = JSON.parse(await sourceValue(dbUrl, columnsSql(table), snapshot)); } catch { fail('pgmq_columns_unreadable'); }
      if (columns === null) continue; // table absent on the source (e.g. archive never created)
      if (!Array.isArray(columns) || !columns.length || columns.some(c => typeof c !== 'string')) fail('pgmq_columns_unreadable');
      const dataPath = join(workDir, `pgmq-${tables.length}.copy`);
      await runQuiet(psqlCommand(), [...PSQL_VALUE, ...snapshotCommands(snapshot), '--command', copyOutSql(table, columns)], { env: readOnly(dbUrl), stdoutPath: dataPath });
      tables.push({ table, columns, dataPath });
    }
  }
  return { queues, tables };
}

/**
 * Read the platform-schema extras from the SOURCE (read-only): triggers and policies on Supabase-owned tables, cron jobs and
 * the migration history (platform-extras.mjs). The migration rows stream into a runner-local file, like pgmq's.
 */
export async function dumpExtras(dbUrl, workDir, { snapshot = null } = {}) {
  // search_path=pg_catalog makes the server write every name schema-qualified (a trigger's function, a policy's helper), so the text
  // still resolves in the restore session, whose own search_path pg_dump empties.
  const env = pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on -c search_path=pg_catalog' });
  return captureExtras({
    value: async sql => (await runQuiet(psqlCommand(), [...PSQL_VALUE, ...snapshotCommands(snapshot), '--command', sql], { env, captureStdout: true })).trim(),
    copyOut: (sql, path) => runQuiet(psqlCommand(), [...PSQL_VALUE, ...snapshotCommands(snapshot), '--command', sql], { env, stdoutPath: path }),
    migrationsPath: join(workDir, 'extras-migrations.copy'),
  });
}

/** The destination's inventory of the same things (read-only), for db_verify. */
export const readDestinationExtras = dbUrl => destinationInventory({ value: sql => sourceValue(dbUrl, sql) });

/** Append the extras section to backup.sql: clear-down, policies, cron, triggers, then the migration history. */
async function writeExtrasSection(append, write, extras) {
  await write(`\n${EXTRAS_SECTION_HEADER}\n${extrasSectionBlocks(extras).join('\n')}\n`);
  if (extras.migrations.present) {
    await write(`${migrationsHead(extras.migrations.columns)}\n`);
    await append(extras.migrations.path);
    await write('\\.\n');
  }
}

/**
 * Copy a file into an open writer without pipeline(): repeated pipelines into
 * one WriteStream each leave listeners on it (MaxListenersExceededWarning).
 * `once` adds and removes its own drain listener.
 */
export async function appendFileTo(out, path, onChunk = null) {
  for await (const chunk of createReadStream(path)) {
    onChunk?.(chunk);
    if (!out.write(chunk)) await once(out, 'drain');
  }
}

/** Append the pgmq section to backup.sql: create-if-missing, COPY rows, reset sequences. */
async function writePgmqSection(append, write, pgmq) {
  await write(`\n${PGMQ_SECTION_HEADER}\nCREATE EXTENSION IF NOT EXISTS "pgmq";\n${pgmq.queues.map(queueCreateSql).join('\n')}\n`);
  for (const { table, columns, dataPath } of pgmq.tables) {
    await write(`${copyInHeader(table, columns)}\n`);
    await append(dataPath);
    await write(`\\.\n${resetSequenceSql(table)}\n`);
  }
}

/**
 * Default dump: the engine's own native capture (roles with
 * --no-role-passwords, schema, data; platform schemas incl. cron/vault
 * excluded), joined into ONE plain SQL file. Source sessions are read-only.
 *
 * `excludeTables` leaves tables out ENTIRELY: no DDL, no data, and every
 * object referencing them is pruned (see exclude-tables.mjs). Returns the
 * excluded + pruned relations so verification can expect their absence.
 *
 * onProgress(pct) gets integers 0-98 from counts only (step boundaries, raw data bytes vs the
 * pg_database_size estimate, assembled part count); never names, paths or data. The caller
 * reports 100 once the dump has returned.
 */
// The real ending: "--\n-- PostgreSQL database dump complete\n--\n\n", and since the 2025 security releases a final
// "\unrestrict <key>" line. Nothing else may follow.
const DUMP_COMPLETE = /\n-- PostgreSQL database (?:cluster )?dump complete\n--\s*(?:\\unrestrict [A-Za-z0-9]+\s*)?$/;

/** The last bytes of a pg_dump / pg_dumpall output must be its completion marker (dump_incomplete otherwise). */
export async function assertDumpComplete(path) {
  const handle = await open(path, 'r');
  try {
    const { size } = await handle.stat();
    const length = Math.min(size, 512);
    const tail = Buffer.alloc(length);
    await handle.read(tail, 0, length, size - length);
    if (!DUMP_COMPLETE.test(tail.toString('utf8'))) fail('dump_incomplete');
  } finally { await handle.close(); }
}

export const DEFAULT_DUMP_TIMEOUT_MIN = 10;
export function parseDumpTimeoutMs(minutes = DEFAULT_DUMP_TIMEOUT_MIN) {
  const n = Number(minutes);
  if (!Number.isFinite(n)) return DEFAULT_DUMP_TIMEOUT_MIN * 60_000;
  return Math.min(30, Math.max(2, Math.round(n))) * 60_000;
}

export async function dumpDatabase(dbUrl, outPath, { excludeTables = [], excludeTableData = [], dumpMode = 'full', dumpTimeoutMs = DEFAULT_DUMP_TIMEOUT_MIN * 60_000, workDir, onProgress = null, sizeOf = databaseSize } = {}) {
  const { captureDatabaseNative } = await import('../../utility/portabase.mjs');
  const pairs = parseExcludeTables(excludeTables);
  const dataPairs = parseExcludeTables(excludeTableData);
  const excludeDataList = dataPairs.map(([s, t]) => `${s}.${t}`);
  const parts = await mkdtemp(join(workDir, 'dump-'));
  let pruned = { droppedRelations: [], droppedObjects: 0 };
  const ownership = createOwnershipTransform();
  let pgmq = null, extras = null;
  // Tables the backup must hold rows for, and the one moment every source read below shares.
  let snapshot = null, tables = [], backupTotals = null;
  const withRows = dumpMode !== 'schema-only';
  const readTables = async () => parseDumpTables(await sourceValue(dbUrl, DUMP_TABLES_SQL, snapshot?.id));
  const report = pct => { if (onProgress) try { onProgress(pct); } catch { /* progress is best effort */ } };
  // Size estimate for byte progress (a count, read-only); unknown -> step boundaries only.
  const estimate = onProgress ? await Promise.resolve().then(() => sizeOf(dbUrl)).catch(() => null) : null;
  try {
    snapshot = await openSharedSnapshot({ command: psqlCommand(), args: PSQL_VALUE, env: readOnly(dbUrl) });
    if (withRows) tables = await readTables();
    // The capture helper builds a full process.env copy; pg_dump gets the minimal one instead.
    const dumpToFile = async (cmd, args, path) => {
      const span = onProgress ? DUMP_SPANS[basename(path)] : null;
      let timer = null;
      if (span) {
        report(span[0]);
        if (span === DUMP_SPANS['.data.raw.sql']) {
          timer = setInterval(() => { stat(path).then(s => report(dumpBytesPct(s.size, estimate)), () => {}); }, DUMP_PROGRESS_POLL_MS);
          timer.unref?.();
        }
      }
      try {
        // Windows turns every line ending of a captured stdout into CRLF, which both breaks the completion marker check
        // and changes the dump. There pg_dump / pg_dumpall write the file themselves (--file keeps LF). Linux is unchanged.
        const winOwnFile = process.platform === 'win32';
        if (winOwnFile) await rm(path, { force: true });
        const lockArgs = cmd === 'pg_dump' && !args.some(a => String(a).startsWith('--lock-wait-timeout')) ? ['--lock-wait-timeout=60000'] : [];
        // Schema and rows from the shared snapshot (pg_dumpall has no such option: roles are read on their own).
        const snapshotArgs = basename(path) !== '.roles.raw.sql' && snapshot ? [`--snapshot=${snapshot.id}`] : [];
        const finalArgs = [...args, ...lockArgs, ...snapshotArgs, ...(winOwnFile ? ['--file', path] : [])];
        const out = await runQuiet(cmd, finalArgs,
          { env: pgEnv(dbUrl, { PGOPTIONS: `-c default_transaction_read_only=on -c statement_timeout=${dumpTimeoutMs}` }), ...(winOwnFile ? {} : { stdoutPath: path }) });
        // pg_dump / pg_dumpall write their completion marker as the very last line: a part that stopped early cannot
        // carry it, even if the exit status looked fine.
        await assertDumpComplete(path);
        return out;
      } finally {
        if (timer) clearInterval(timer);
        if (span) report(span[1]);
      }
    };
    const filterRawSchema = async path => {
      if (!pairs.length) return null;
      pruned = pruneExcludedSchema(await readFile(path, 'utf8'), pairs);
      await writeFile(path, pruned.sql, { mode: 0o600 });
      return { dataArgs: excludeTableArgs(pruned.droppedRelations) };
    };
    const dumpLimits = dumpMode === 'schema-only' ? { databaseSchemaOnly: true } : null;
    const result = await captureDatabaseNative(dbUrl, parts, dumpLimits, excludeDataList, { dumpToFile, inventoryFor: async () => null,
      excludeTableArgs: excludeTableArgs(pairs), filterRawSchema });
    // Two independent read-only source reads (own connections, own output files): run together. Both settle before
    // any error is raised, so no read is left running while the run cleans up; pgmq's error wins when both fail.
    const [pgmqRead, extrasRead] = await Promise.allSettled([
      dumpMode === 'schema-only' ? null : dumpPgmq(dbUrl, parts, { excludePairs: pairs, snapshot: snapshot?.id }),
      dumpMode === 'data-only' ? null : dumpExtras(dbUrl, parts, { snapshot: snapshot?.id })]);
    if (pgmqRead.status === 'rejected') throw pgmqRead.reason;
    if (extrasRead.status === 'rejected') throw extrasRead.reason;
    pgmq = pgmqRead.value; extras = extrasRead.value;
    if (withRows && !snapshot) {
      // No shared moment: a table dropped during the dump is not missing, so only tables there before and after count.
      const after = new Set((await readTables()).map(([schema, name]) => relKey(schema, name)));
      tables = tables.filter(([schema, name]) => after.has(relKey(schema, name)));
    }
    // Every source read is done: let the source's snapshot go before the slower local work.
    await snapshot?.close();
    report(88);
    // A path (archive mode) or an open Writable (streaming mode: the compressor input).
    const out = typeof outPath === 'string' ? createWriteStream(outPath, { flags: 'wx', mode: 0o600 }) : outPath;
    // Counts what is really written, to check it against the source's tables and to close the file with its totals.
    const written = createDumpRowCounter();
    const write = text => new Promise((resolve, reject) => { written.write(text); out.write(text, error => error ? reject(error) : resolve()); });
    const append = path => appendFileTo(out, path, written.write);
    const sqlFiles = result.files.filter(name => {
      if (!name.endsWith('.sql')) return false;
      if (dumpMode === 'schema-only' && name === 'data.sql') return false;
      if (dumpMode === 'data-only' && (name === 'roles.sql' || name === 'schema.sql')) return false;
      return true;
    });
    for (const [index, file] of sqlFiles.entries()) {
      if (index) report(88 + Math.floor((10 * index) / sqlFiles.length));
      if (file === 'roles.sql') {
        // Small file: idempotent CREATE ROLE + GRANT to the restoring user.
        await write(idempotentRolesSql(await readFile(join(parts, file), 'utf8')));
        continue;
      }
      if (file === 'schema.sql') {
        // DDL only (no rows): drop platform-admin ownership, defer other non-postgres OWNER TO.
        const text = await readFile(join(parts, file), 'utf8');
        await write(text.split('\n').map(line => ownership.apply(line)).filter(line => line !== null).join('\n'));
        continue;
      }
      await append(join(parts, file));
    }
    // After all ordinary data, before deferred ownership.
    if (pgmq?.queues.length) await writePgmqSection(append, write, pgmq);
    // After every ordinary object (a trigger needs its function, a policy its helper), before deferred ownership.
    if (extras) await writeExtrasSection(append, write, extras);
    await write(ownership.tail());
    await write('\n');
    const { counts, openCopyAtEnd } = written.finish();
    if (openCopyAtEnd) fail('backup_structure_invalid');
    if (withRows) {
      const expected = [...tables, ...(pgmq?.tables || []).map(({ table }) => ['pgmq', table])];
      const missing = missingTables(expected, counts, [...pairs, ...pruned.droppedRelations, ...dataPairs]);
      // `missing` is a count for the private run record; names stay here.
      if (missing.length) throw Object.assign(new Error('dump_table_missing'), { code: 'dump_table_missing', missing: missing.length });
    }
    const closing = backupEnd(counts);
    backupTotals = closing.end;
    await write(closing.line);
    await new Promise((resolve, reject) => { out.once('error', reject); out.end(resolve); });
  } catch (error) {
    // The session holding the snapshot dropped, so the reads that needed it failed: say that, not a bare tool_failed.
    if (error?.code === 'tool_failed' && await snapshot?.lost()) fail('dump_snapshot_lost');
    throw error;
  } finally {
    await snapshot?.close();
    await rm(parts, { recursive: true, force: true });
  }
  return { backupEnd: backupTotals, sharedSnapshot: Boolean(snapshot), excludedRelations: [...pairs, ...pruned.droppedRelations], prunedObjects: pruned.droppedObjects,
    owners: { ...ownership.counts },
    ...(pgmq ? { pgmq: { queues: pgmq.queues.length, tables: pgmq.tables.length } } : {}),
    // Counts for the run record; the names and hashes db_verify compares stay apart so they never reach the log.
    ...(extras ? { extras: countsOf(extras), extrasInventory: inventoryOf(extras) } : {}) };
}

const SCHEMA_FILTER = APP_SCHEMA_FILTER;
/** Application relations (tables, views, matviews, sequences, foreign tables) as [schema, name, kind]. */
export const RELATION_INVENTORY_SQL = `SELECT coalesce(json_agg(json_build_array(n.nspname, c.relname, c.relkind) ORDER BY n.nspname, c.relname), '[]')::text`
  + ` FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','S','f')`
  + ` AND ((${SCHEMA_FILTER}) OR ${PGMQ_INVENTORY_FILTER})`;

/** The source database's clock, so the listing check below is not fooled by files added during the run. */
export async function sourceClock(dbUrl) {
  const value = await sourceValue(dbUrl, 'SELECT now()::text');
  if (!/^[0-9: .+-]{19,40}$/.test(value)) fail('storage_listing_unchecked');
  return value;
}

/** Every `bucket/name` Supabase records as present since before the copy listed anything. Names only. */
export async function sourceObjectNames(dbUrl, since) {
  if (!/^[0-9: .+-]{19,40}$/.test(since)) fail('storage_listing_unchecked');
  const out = await sourceValue(dbUrl, `SELECT coalesce(json_agg(json_build_array(bucket_id, name)), '[]') FROM storage.objects WHERE created_at <= '${since}'::timestamptz`);
  const rows = JSON.parse(out);
  if (!Array.isArray(rows)) fail('storage_listing_unchecked');
  return rows;
}

/** Recorded objects the API walk never returned. Excluded items and Supabase's folder placeholders are not missing. */
export function unlistedObjects(recorded, index, { excludeBuckets = [], excludeObjects = [] } = {}) {
  const listed = new Set(index.objects.map(object => `${object.bucket}\0${object.name}`));
  return recorded.filter(([bucket, name]) => !listed.has(`${bucket}\0${name}`)
    && !excludeBuckets.includes(bucket) && !isExcludedObject({ bucket, name }, excludeObjects)
    && !String(name).endsWith('.emptyFolderPlaceholder')).length;
}

/** pg_database_size of the source (read-only), for the maxDumpBytes check before any dump starts. */
export async function databaseSize(dbUrl) {
  const out = await runQuiet(psqlCommand(), ['--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set', 'ON_ERROR_STOP=1',
    '--command', 'SELECT pg_database_size(current_database())'], { env: pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on' }), captureStdout: true });
  const size = Number(String(out).trim());
  return Number.isSafeInteger(size) && size >= 0 ? size : null;
}

/** Read-only catalog listing used for blind verification (names stay in the runner). */
export async function relationInventory(dbUrl) {
  const out = await runQuiet(psqlCommand(), ['--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set', 'ON_ERROR_STOP=1',
    '--command', RELATION_INVENTORY_SQL], { env: pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on' }), captureStdout: true });
  try { return JSON.parse(out.trim() || '[]'); } catch { fail('inventory_unreadable'); }
}

/**
 * Source vs destination relation sets. Excluded tables and the objects pruned
 * with them are expected to be absent and are ignored on both sides.
 */
export function compareRelations(source, target, excluded = []) {
  // pgmq is compared only when the source uses it; a destination that merely has the extension is not a mismatch.
  if (!source.some(([schema]) => schema === 'pgmq')) target = target.filter(([schema]) => schema !== 'pgmq');
  const skip = new Set(excluded.map(([schema, name]) => JSON.stringify([schema, name])));
  const keyed = rows => new Set(rows.filter(([schema, name]) => !skip.has(JSON.stringify([schema, name]))).map(row => JSON.stringify(row)));
  const expected = keyed(source), actual = keyed(target);
  const present = new Set(target.map(([schema, name]) => JSON.stringify([schema, name])));
  return {
    expected: expected.size,
    missing: [...expected].filter(key => !actual.has(key)).length,
    unexpected: [...actual].filter(key => !expected.has(key)).length,
    excludedAbsent: [...skip].filter(key => !present.has(key)).length,
  };
}

/**
 * Customer grants that live outside any schema (db_verify). The roles section
 * restores some grants tolerantly (see cleanRoleLine), so a skipped one must
 * still fail the copy: memberships whose MEMBER is a customer role
 * (pg_auth_members) and parameter ACL entries whose GRANTEE is a customer role
 * or PUBLIC (pg_parameter_acl, PG15+, when the catalog exists). Platform roles,
 * pg_* roles and the restoring user (postgres) are left out: the target has
 * its own, and the restore grants every copied role to postgres. Names stay in
 * the runner; only counts reach details.
 */
export const MEMBERSHIP_INVENTORY_SQL = `SELECT json_build_object('members', coalesce((SELECT json_agg(json_build_array(g.role, g.member, g.admin) ORDER BY g.role, g.member)`
  + ` FROM (SELECT r.rolname AS role, m.rolname AS member, bool_or(a.admin_option) AS admin FROM pg_auth_members a`
  + ` JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member GROUP BY r.rolname, m.rolname) g), '[]'),`
  + ` 'parameterAcl', to_regclass('pg_catalog.pg_parameter_acl') IS NOT NULL)::text`;
export const PARAMETER_ACL_INVENTORY_SQL = `SELECT coalesce(json_agg(json_build_array(p.parname, coalesce(g.rolname, 'PUBLIC'), x.privilege_type, x.is_grantable)`
  + ` ORDER BY p.parname), '[]')::text FROM pg_catalog.pg_parameter_acl p CROSS JOIN LATERAL aclexplode(p.paracl) x`
  + ` LEFT JOIN pg_roles g ON g.oid = x.grantee`;

/** A role whose grants are the customer's: not a Supabase platform role, not pg_*, not the restoring user. */
export function isCustomerRole(name) {
  if (name === 'PUBLIC') return true;
  if (name === 'postgres' || name.startsWith('pg_')) return false;
  return !/^(?:anon|authenticated|authenticator|cli_login_.*|dashboard_user|pgbouncer|service_role|supabase_.*|pgsodium_keyholder|pgsodium_keyiduser|pgsodium_keymaker|pgtle_admin)$/.test(name);
}

/** Read-only { members: [[role, member, admin]], parameters: [[name, grantee, privilege, grantable]] | null }. */
export async function grantInventory(dbUrl) {
  const value = async sql => (await runQuiet(psqlCommand(), [...PSQL_VALUE, '--command', sql],
    { env: pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on' }), captureStdout: true })).trim();
  try {
    const base = JSON.parse(await value(MEMBERSHIP_INVENTORY_SQL));
    return { members: base.members, parameters: base.parameterAcl ? JSON.parse(await value(PARAMETER_ACL_INVENTORY_SQL)) : null };
  } catch (error) { if (error.code) throw error; fail('grant_inventory_unreadable'); }
}

/**
 * Source customer grants missing on the target. Only `missing` fails the copy
 * (a target may already carry extra grants for its own roles); parameter ACLs
 * are compared only when the source has the catalog. A target without it while
 * the source has customer parameter grants counts them all as missing.
 */
export function compareGrants(source, target) {
  const keys = rows => new Set((rows || []).map(row => JSON.stringify(row)));
  // One entry per (role, member) pair; PG16+ may list one row per grantor, so OR the admin options.
  const pairs = rows => {
    const byPair = new Map();
    for (const [role, member, admin] of rows) {
      const key = JSON.stringify([role, member]);
      byPair.set(key, [role, member, Boolean(byPair.get(key)?.[2] || admin)]);
    }
    return [...byPair.values()];
  };
  const diff = (expected, actual) => ({ expected: expected.size, missing: [...expected].filter(key => !actual.has(key)).length });
  const members = diff(keys(pairs(source.members.filter(([, member]) => isCustomerRole(member)))),
    keys(pairs(target.members.filter(([, member]) => isCustomerRole(member)))));
  const parameters = source.parameters === null ? { expected: 0, missing: 0, compared: false }
    : { ...diff(keys(source.parameters.filter(([, grantee]) => isCustomerRole(grantee))), keys(target.parameters)), compared: true };
  return { members, parameters, missing: members.missing + parameters.missing };
}

/**
 * Exact row counts (db_verify). Every compared table — source tables and
 * partitioned tables in the inventory scope (which includes pgmq.meta and the
 * q_/a_ tables when the source uses pgmq), minus excluded/pruned ones — is
 * counted with `SELECT count(*)` on both sides. Only counts and table names
 * are kept; never row data.
 */
export const COUNTED_KINDS = Object.freeze(['r', 'p']);
export const ROW_COUNT_CONCURRENCY = 4;
export const ROW_COUNT_BATCH = 20;
/** Cap on per-table entries kept in the private mismatch list (the count is always exact). */
export const ROW_MISMATCH_LIST_MAX = 200;

const quoteIdent = name => `"${String(name).replaceAll('"', '""')}"`;
const relKey = (schema, name) => JSON.stringify([schema, name]);

const COPY_HEADER_RE = /^COPY ("(?:[^"]|"")+")\.("(?:[^"]|"")+")(?:\s+\(.*\))?\s+FROM stdin;$/;
const unquoteIdent = quoted => quoted.slice(1, -1).replaceAll('""', '"');

/**
 * Count exact rows per table from a plain-SQL dump stream (pg_dump --data-only --quote-all-identifiers
 * and Portabase's pgmq COPY blocks). Because COPY text format escapes embedded newlines as \n, each line
 * between `COPY "schema"."table" (...) FROM stdin;` and `\.` is exactly one row from the consistent MVCC
 * snapshot taken during pg_dump. Scanning raw Buffer bytes inside COPY blocks avoids UTF-8 decoding and
 * per-row allocations even on multi-GB dumps with huge TOAST values.
 */
export function createDumpRowCounter() {
  const counts = new Map();
  let hasDataSection = false;
  let end = null; // the backup's own end line, only while nothing follows it
  let inCopyKey = null;
  let inCopyCount = 0;
  let carry = Buffer.alloc(0);
  let carryLong = false;

  const handleHeaderLine = lineBuf => {
    const length = lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d ? lineBuf.length - 1 : lineBuf.length;
    if (length === 0) return;
    end = null;
    const first = lineBuf[0];
    if (first !== 0x53 /* S */ && first !== 0x2d /* - */ && first !== 0x43 /* C */) return;
    const line = lineBuf.subarray(0, length).toString('utf8');
    if (first === 0x2d) end = parseBackupEnd(line);
    if (line === 'SET session_replication_role = replica;' || line === PGMQ_SECTION_HEADER) {
      hasDataSection = true;
      return;
    }
    if (!hasDataSection) return;
    if (first === 0x43 /* C */ && line.endsWith('FROM stdin;')) {
      const m = COPY_HEADER_RE.exec(line);
      if (m) {
        inCopyKey = relKey(unquoteIdent(m[1]), unquoteIdent(m[2]));
        inCopyCount = counts.get(inCopyKey) || 0;
      }
    }
  };

  const isCopyEnd = (buf, start, end) => {
    const len = end > start && buf[end - 1] === 0x0d ? end - 1 - start : end - start;
    return len === 2 && buf[start] === 0x5c /* \ */ && buf[start + 1] === 0x2e /* . */;
  };

  const write = chunk => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (buf.length === 0) return;
    let pos = 0;
    if (carryLong || carry.length > 0) {
      const nl = buf.indexOf(0x0a);
      if (nl === -1) {
        if (inCopyKey !== null) {
          if (carryLong || carry.length + buf.length > 3) { carryLong = true; carry = Buffer.alloc(0); }
          else carry = Buffer.concat([carry, buf]);
        } else {
          carry = Buffer.concat([carry, buf]);
        }
        return;
      }
      if (inCopyKey !== null) {
        if (!carryLong && carry.length + nl <= 3) {
          const line = Buffer.concat([carry, buf.subarray(0, nl)]);
          if (isCopyEnd(line, 0, line.length)) { counts.set(inCopyKey, inCopyCount); inCopyKey = null; }
          else inCopyCount++;
        } else {
          inCopyCount++;
        }
      } else {
        handleHeaderLine(Buffer.concat([carry, buf.subarray(0, nl)]));
      }
      carry = Buffer.alloc(0);
      carryLong = false;
      pos = nl + 1;
    }
    while (pos < buf.length) {
      const nl = buf.indexOf(0x0a, pos);
      if (nl === -1) {
        const rem = buf.length - pos;
        if (inCopyKey !== null && rem > 3) { carryLong = true; carry = Buffer.alloc(0); }
        else carry = Buffer.from(buf.subarray(pos));
        return;
      }
      if (inCopyKey !== null) {
        if (isCopyEnd(buf, pos, nl)) { counts.set(inCopyKey, inCopyCount); inCopyKey = null; }
        else inCopyCount++;
      } else {
        handleHeaderLine(buf.subarray(pos, nl));
      }
      pos = nl + 1;
    }
  };

  const finish = () => {
    if (carryLong || carry.length > 0) {
      if (inCopyKey !== null) {
        if (!carryLong && isCopyEnd(carry, 0, carry.length)) { counts.set(inCopyKey, inCopyCount); inCopyKey = null; }
        else inCopyCount++;
      } else {
        handleHeaderLine(carry);
      }
      carry = Buffer.alloc(0);
      carryLong = false;
    }
    // A table's data block that never reached its `\.` end line: the dump was cut off inside a table.
    // psql would load the rows it has and report nothing wrong, so this is the one fault only a read of the dump finds.
    const openCopyAtEnd = inCopyKey !== null;
    if (inCopyKey !== null) { counts.set(inCopyKey, inCopyCount); inCopyKey = null; }
    return { hasDataSection, counts, openCopyAtEnd, end };
  };

  return { write, finish };
}

/** Stream a plain-SQL backup file from disk and count exact COPY rows per table. */
export async function countDumpFileRows(path) {
  const counter = createDumpRowCounter();
  for await (const chunk of createReadStream(path)) counter.write(chunk);
  return counter.finish();
}

/** [schema, name] of every counted source table, excluded/pruned ones left out, in inventory order. */
export function countedTables(relations, excluded = []) {
  const skip = new Set(excluded.map(([schema, name]) => relKey(schema, name)));
  const seen = new Set();
  const out = [];
  for (const [schema, name, kind] of relations) {
    const key = relKey(schema, name);
    if (!COUNTED_KINDS.includes(kind) || skip.has(key) || seen.has(key)) continue;
    seen.add(key);
    out.push([schema, name]);
  }
  return out;
}

/** One read-only statement counting a batch of tables: a JSON array of counts, in order. */
export function rowCountSql(tables) {
  if (!tables.length) fail('row_count_empty_batch');
  return `SELECT json_build_array(${tables.map(([schema, name]) => `(SELECT count(*) FROM ${quoteIdent(schema)}.${quoteIdent(name)})`).join(', ')})::text`;
}

/**
 * Counts for `tables` (aligned array of non-negative integers). Read-only
 * sessions with row_security=off: a table RLS would filter fails loudly
 * instead of being silently under-counted. Batches run `concurrency` at a
 * time; psql stderr is dropped.
 */
export async function tableRowCounts(dbUrl, tables, { concurrency = ROW_COUNT_CONCURRENCY, batch = ROW_COUNT_BATCH, query } = {}) {
  // Exact counts on big tables can pass Supabase's 2-minute default; the pooler drops PGOPTIONS, so it is set in the session.
  const run = query || (sql => runQuiet(psqlCommand(), [...PSQL_VALUE, '--command', 'SET statement_timeout = 0', '--command', sql],
    { env: pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on -c row_security=off' }), captureStdout: true }));
  const batches = [];
  for (let at = 0; at < tables.length; at += batch) batches.push(tables.slice(at, at + batch));
  const counts = new Array(tables.length);
  let next = 0;
  const worker = async () => {
    while (next < batches.length) {
      const index = next++;
      let values;
      try { values = JSON.parse(String(await run(rowCountSql(batches[index]))).trim()); } catch { fail('row_count_failed'); }
      if (!Array.isArray(values) || values.length !== batches[index].length
        || values.some(value => !Number.isSafeInteger(value) || value < 0)) fail('row_count_unreadable');
      values.forEach((value, offset) => { counts[index * batch + offset] = value; });
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, batches.length) }, worker));
  return counts;
}

/**
 * Compare exact counts. Tables missing on the destination are already
 * relation mismatches and are not counted again here.
 */
export function compareRowCounts(tables, sourceCounts, destCounts) {
  const mismatches = [];
  let sourceTotal = 0, destTotal = 0, mismatched = 0;
  tables.forEach(([schema, name], i) => {
    const source = sourceCounts[i], dest = destCounts[i];
    sourceTotal += source; destTotal += dest;
    if (source !== dest) {
      mismatched++;
      if (mismatches.length < ROW_MISMATCH_LIST_MAX) mismatches.push({ table: `${schema}.${name}`, source, dest });
    }
  });
  return { tables: tables.length, sourceTotal, destTotal, mismatched, mismatches };
}

/** Operator lines for the row-count part of db_verify (bench output): counts and table names only. */
export function rowCountLines(database) {
  const rows = database?.rows;
  if (!rows) return [];
  return [
    `rows               tables ${rows.tables}  source ${rows.sourceTotal}  dest ${rows.destTotal}  mismatched ${rows.mismatched}`,
    ...rows.mismatches.map(m => `row_mismatch       ${m.table}  source ${m.source}  dest ${m.dest}`),
    ...(rows.mismatched > rows.mismatches.length ? [`row_mismatch       … ${rows.mismatched - rows.mismatches.length} more`] : []),
  ];
}

/** psql/server wording for lock-table exhaustion (SQLSTATE 53200). */
export const LOCK_EXHAUSTED = /out of shared memory|max_locks_per_transaction|\b53200\b/i;
/** Same values as GRANT_SKIPPED_SQLSTATE / GRANT_SKIPPED_MARKER in utility/portabase.mjs (asserted by tests). */
export const GRANT_SKIPPED_SQLSTATE = 'PB002';
export const GRANT_SKIPPED_MARKER = 'portabase_grant_skipped';
const GRANT_SKIPPED = new RegExp(`WARNING:\\s+(?:${GRANT_SKIPPED_SQLSTATE}\\b|.*${GRANT_SKIPPED_MARKER})`);
/** Errors stop the script and print only `psql:<file>:<line>: ERROR:  <SQLSTATE>` (no message text). */
const PSQL_ERRORS = ['--set', 'ON_ERROR_STOP=1', '--set', 'VERBOSITY=sqlstate'];
export const RESTORE_TRANSACTION_MODES = Object.freeze(['auto', 'single', 'none']);

/**
 * Standard restore of the single backup file.
 * - transaction 'single': one `psql --single-transaction` (atomic). If the
 *   server runs out of lock slots it fails with `restore_lock_exhausted`.
 * - transaction 'none': psql autocommit, statement by statement (not atomic;
 *   stops at the first error).
 * ('auto' is resolved by runFanoutCopy: single, then none on lock exhaustion.)
 */
/** SQL that labels the destination as a PortaBase copy (see copyMarker in cloud/enclave-job/sealed-copy.mjs). */
export function markTargetSql(marker) {
  if (typeof marker !== 'string' || !/^portabase-copy v1 source=[a-z0-9]{20}$/.test(marker)) fail('invalid_target_marker');
  return `DO $portabase_mark$ BEGIN EXECUTE format('COMMENT ON DATABASE %I IS %L', current_database(), '${marker}'); END $portabase_mark$;`;
}

export async function restoreDatabase(dbUrl, backupPath, { transaction = 'single', cleanScript = null, input = null, mark = null } = {}) {
  if (!['single', 'none'].includes(transaction)) fail('invalid_restore_transaction');
  // The label goes LAST, in the same transaction as the load: committed together or not at all.
  const markArgs = mark ? ['--command', markTargetSql(mark)] : [];
  // Replace = the clean script and the backup in ONE transaction: any failure, even at the last row, rolls back the
  // clean too, so the destination stays exactly as it was. Never statement by statement.
  if (cleanScript && transaction !== 'single') fail('replace_requires_single_transaction');
  // input: the backup's plaintext as a stream (decrypted from the sealed file); psql reads it from stdin.
  const files = [...(cleanScript ? ['--file', cleanScript] : []), '--file', input ? '-' : backupPath];
  // Deferred OWNER TO statements that could not apply raise a fixed marker NOTICE; only the count is kept.
  const ownerSkips = { pattern: new RegExp(`NOTICE:\\s+(?:${OWNER_SKIPPED_SQLSTATE}\\b|.*${OWNER_SKIPPED_MARKER})`), count: 0 };
  // Tolerated role/parameter grants that could not apply raise a fixed marker WARNING (cleanRoleLine); count only.
  let grantSkips = 0;
  // Platform-schema extras (triggers, policies, cron jobs, migration history) the restoring role could not create: one fixed
  // SQLSTATE per kind, counted here and compared again by db_verify.
  const extraSkips = newSkipCounters();
  const diagnostics = psqlDiagnostics();
  const onStderrLine = line => {
    if (GRANT_SKIPPED.test(line)) grantSkips++;
    for (const counter of Object.values(extraSkips)) if (counter.pattern.test(line)) counter.count++;
    diagnostics.onLine(line);
  };
  try {
    // Pooler drops PGOPTIONS; set session timeouts inside the restore transaction so large loads / index builds never time out.
    await runQuiet(psqlCommand(), ['--no-psqlrc', '--quiet', ...(transaction === 'single' ? ['--single-transaction'] : []),
      ...PSQL_ERRORS, '--command', 'SET statement_timeout = 0; SET lock_timeout = 0;', ...files, ...markArgs],
    { env: pgEnv(dbUrl), stderrProbe: { pattern: LOCK_EXHAUSTED, code: 'restore_lock_exhausted' }, stderrCounter: ownerSkips,
      onStderrLine, stdin: input });
  } catch (error) { throw Object.assign(error, { diagnostic: diagnostics.first }); }
  return { ownerSkips: ownerSkips.count, grantSkips, extraSkips: Object.fromEntries(Object.entries(extraSkips).map(([kind, counter]) => [kind, counter.count])) };
}

/**
 * Clean phase on the TARGET: run the clean script in psql autocommit (each
 * statement its own transaction; batched drops COMMIT inside their DO block).
 */
export async function cleanDatabase(dbUrl, scriptPath) {
  const diagnostics = psqlDiagnostics();
  try {
    await runQuiet(psqlCommand(), ['--no-psqlrc', '--quiet', ...PSQL_ERRORS, '--file', scriptPath],
      { env: pgEnv(dbUrl), stderrProbe: { pattern: LOCK_EXHAUSTED, code: 'clean_lock_exhausted' }, onStderrLine: diagnostics.onLine });
  } catch (error) { throw Object.assign(error, { diagnostic: diagnostics.first }); }
}

/** Read-only destination inventory for the clean script (see clean-target.mjs). */
export async function cleanInventory(dbUrl, plan) {
  const value = async sql => (await runQuiet(psqlCommand(), [...PSQL_VALUE, '--command', sql],
    { env: pgEnv(dbUrl, { PGOPTIONS: '-c default_transaction_read_only=on' }), captureStdout: true })).trim();
  let inventory;
  try { inventory = JSON.parse(await value(cleanInventorySql(plan))); } catch (error) { if (error.code) throw error; fail('clean_inventory_unreadable'); }
  inventory.pgmqQueues = [];
  if (inventory.pgmq && plan.pgmqTables.length) {
    try { inventory.pgmqQueues = JSON.parse(await value(cleanPgmqSql(plan.pgmqTables))); } catch (error) { if (error.code) throw error; fail('clean_inventory_unreadable'); }
  }
  return inventory;
}

/**
 * Default routine_fixup client (see routine-fixup.mjs). Reads on either side
 * are read-only sessions; search_path=pg_catalog makes every regprocedure
 * schema-qualified. Target writes go through `--command` only (never
 * --file/stdin, so CR survives) with stderr reduced to a SQLSTATE probe.
 */
/** The fix-up's failure keeps only the tool's exit status and the first Postgres SQLSTATE (no message text, no names). */
const fixupError = (code, error, diagnostic = null) => Object.assign(new Error(code),
  { code, exitCode: Number.isInteger(error?.exitCode) ? error.exitCode : null, ...(diagnostic ? { diagnostic } : {}) });

/**
 * Each psql session is idempotent, so a CONNECTION failure (psql "connection bad": exit 2, or a `psql: error:` line for the
 * target exec) is retried: 3 attempts, waiting 3 s then 10 s. A SQL error is thrown at once. After the last attempt the
 * same error is thrown as before. `{ sleep, run }` are injectable for tests.
 */
const FIXUP_RETRY_WAITS_MS = [3000, 10000];
const PSQL_CONNECTION_EXIT = 2;

export function routineFixupClient(sourceUrl, targetUrl, { sleep = ms => new Promise(resolve => setTimeout(resolve, ms)), run = runQuiet } = {}) {
  const READ_OPTIONS = '-c default_transaction_read_only=on -c search_path=pg_catalog';
  // attempt(): one whole psql session; returns its result or throws the final error; isConnection(error, state) decides a retry.
  const withRetry = async (attempt, isConnection) => {
    for (let n = 0; ; n++) {
      const state = {};
      try { return await attempt(state); }
      catch (error) {
        if (n >= FIXUP_RETRY_WAITS_MS.length || !isConnection(error, state)) throw error;
        await sleep(FIXUP_RETRY_WAITS_MS[n]);
      }
    }
  };
  const query = (dbUrl, side) => sql => withRetry(async () => {
    try {
      return await run(psqlCommand(), [...PSQL_VALUE, '--command', sql], { env: pgEnv(dbUrl, { PGOPTIONS: READ_OPTIONS }), captureStdout: true });
    } catch (error) { throw fixupError(`routine_fixup_${side}_query_failed`, error); }
  }, error => error?.exitCode === PSQL_CONNECTION_EXIT);
  return {
    sourceQuery: query(sourceUrl, 'source'),
    targetQuery: query(targetUrl, 'target'),
    targetExec: commands => withRetry(async state => {
      const diagnostics = psqlDiagnostics();
      state.diagnostics = diagnostics;
      try {
        await run(psqlCommand(), ['--no-psqlrc', '--quiet', ...PSQL_ERRORS, ...commands.flatMap(command => ['--command', command])],
          { env: pgEnv(targetUrl, { PGOPTIONS: '-c search_path=pg_catalog -c check_function_bodies=off' }), onStderrLine: line => diagnostics.onLine(line) });
      } catch (error) { throw fixupError('routine_fixup_failed', error, diagnostics.first); }
    }, (error, state) => state.diagnostics?.first?.connection === true),
  };
}

/** routine_fixup: source read-only, target CR-safe re-definitions and REVOKEs only. Counts only. */
export async function routineFixup(sourceUrl, targetUrl) {
  return fixupRoutines(routineFixupClient(sourceUrl, targetUrl));
}

const safeErrorCode = (error, fallback) => (typeof error?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) ? error.code : fallback);

/**
 * Why a copy did not match, as a fixed code (never data): the thrown error
 * code, else a Storage error recorded alongside a DB failure, else which side
 * failed verification. null for a match.
 */
export function copyFailureReason(run) {
  if (run?.result?.verification === 'match') return null;
  const d = run?.details || {};
  // A Storage key refusal is the one cause the customer can fix: never hide it behind a DB error.
  const storageAuth = isKeyAuthCode(d.storageError) ? d.storageError : null;
  const code = [storageAuth, d.error, d.storageError, d.reason].find(value => typeof value === 'string' && /^[a-z0-9_]{1,64}$/.test(value));
  return code || 'verification_failed';
}

/** Phases whose failures are Storage failures (both modes). */
const STORAGE_PHASES = new Set(['storage_stage', 'storage_stream', 'storage_clear', 'storage', 'verify']);
const isStorageFailure = (error, phase) => STORAGE_PHASES.has(phase) || /^storage_/.test(typeof error?.code === 'string' ? error.code : '');

/**
 * Reason for the sealed summary: copyFailureReason, except that a Storage failure is always one
 * of STORAGE_REASONS (storage_auth, storage_not_found, …). The finer private code (e.g.
 * storage_auth_legacy_keys_disabled, kept for the console key hint) never reaches the summary.
 */
export function summaryReason(run) {
  const code = copyFailureReason(run);
  if (!code) return null;
  const d = run?.details || {};
  if (code === d.storageError && STORAGE_REASONS.includes(d.storageReason)) return d.storageReason;
  if (/^storage_/.test(code) && code !== 'storage_mismatch' && !STORAGE_REASONS.includes(code)) return storageReason({ code });
  return code;
}

/** The summary line: `result match` or `result fail (<code>)` (guest-run.sh allowlists exactly this shape). */
export function resultLine(run) {
  const reason = summaryReason(run);
  return `${'result'.padEnd(18)} ${reason ? `fail (${reason})` : 'match'}`;
}

async function timed(timings, phase, fn) {
  const started = performance.now();
  try { return await fn(); } finally { timings[phase] = Math.round(performance.now() - started); }
}

/**
 * Run one copy. Never throws for copy failures: returns
 * { result: { schemaVersion, verification }, timings, details }. `details`
 * is private (operator log only).
 */
export async function runFanoutCopy(options, deps = {}) {
  const timings = {};
  const details = { phase: 'start' };
  // Everything written to the private log passes the credential guard first.
  const guard = deps.redactor || createRedactor({ env: process.env, secrets: [options.source?.dbUrl, options.target?.dbUrl,
    options.source?.storageKey, options.target?.storageKey].filter(Boolean) });
  const log = event => (deps.privateLog || (() => {}))(guard.redactValue(event));
  const copiers = parseCopierCount(options.copiers ?? DEFAULT_COPIERS);
  const chunkBytes = parseChunkBytes(options.chunkBytes ?? DEFAULT_CHUNK_BYTES);
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const perLane = options.perLane ?? 1;
  if (!Number.isSafeInteger(perLane) || perLane < 1 || perLane > 32) fail('invalid_per_lane');
  const stageRoot = assertStagePath(options.stageDir);
  let excludeBuckets;
  const excludePairs = parseExcludeTables(options.excludeTables);
  const excludeTables = excludePairs.map(pair => pair.join('.'));
  const excludeDataPairs = parseExcludeTables(options.excludeTableData);
  const excludeTableData = excludeDataPairs.map(pair => pair.join('.'));
  const dumpMode = options.dumpMode ?? 'full';
  if (!['full', 'schema-only', 'data-only'].includes(dumpMode)) fail('invalid_dump_mode');
  const dumpTimeoutMs = parseDumpTimeoutMs(options.dumpTimeoutMin);
  try { excludeBuckets = validateExcludeBuckets(options.excludeBuckets); } catch { fail('invalid_exclude_buckets'); }
  const excludeObjects = parseSelectionList(options.excludeObjects);
  const streaming = options.streaming === true;
  const dumpCompress = options.dumpCompress ?? DEFAULT_DUMP_COMPRESS;
  const maxDumpBytes = options.maxDumpBytes === undefined || options.maxDumpBytes === null ? null : options.maxDumpBytes;
  if (maxDumpBytes !== null && !(Number.isSafeInteger(maxDumpBytes) && maxDumpBytes > 0)) fail('invalid_max_dump_bytes');
  if (maxDumpBytes !== null && !streaming) fail('max_dump_bytes_requires_streaming');
  if (streaming) {
    if (!DUMP_COMPRESS.includes(dumpCompress)) fail('invalid_dump_compress');
    if (deps.locker || options.savings) fail('streaming_locker_unsupported');
  }
  const zstdLevel = parseZstdLevel(options.zstdLevel ?? DEFAULT_ZSTD_LEVEL);
  if (options.savings && !deps.locker) fail('savings_requires_locker');
  // Destructive, destination-only, and refused unless every guard holds.
  const cleanTarget = options.cleanTarget !== undefined && options.cleanTarget !== false;
  if (cleanTarget) assertCleanTargetAllowed(options);
  const restoreTransaction = options.restoreTransaction ?? 'auto';
  if (!RESTORE_TRANSACTION_MODES.includes(restoreTransaction)) fail('invalid_restore_transaction');
  // A replace is all-or-nothing: never statement by statement.
  if (cleanTarget && restoreTransaction === 'none') fail('replace_requires_single_transaction');
  // Replace only: true = skip files the destination already has unchanged; false = upload every file.
  const onlyChanged = options.onlyChanged === true;
  if (options.markTarget !== undefined && options.markTarget !== null) markTargetSql(options.markTarget); // refuse a bad label early
  // The manifest is kept for the subscription's length; without a horizon it may not be persisted.
  if (deps.locker && manifestExpired({ retainUntil: options.retainUntil })) fail('locker_retention_required');
  assertDistinctTarget(options);

  await mkdir(stageRoot, { recursive: true, mode: 0o700 });
  const stage = await mkdtemp(join(stageRoot, 'fanout-'));
  const src = join(stage, 'src'), dst = join(stage, 'dst');
  const transport = deps.transport || createDirectoryTransport(join(stage, 'transfer'));
  const dump = deps.dumpDatabase || dumpDatabase;
  const restore = deps.restoreDatabase || restoreDatabase;
  const reader = deps.storageReader || createStorageReader({ url: options.source.storageUrl, key: options.source.storageKey });
  const writer = deps.storageWriter || createStorageWriter({ url: options.target.storageUrl, key: options.target.storageKey });
  const relations = deps.relationInventory || relationInventory;
  // onPhase gets the phase name only (a fixed identifier, never data); a throwing hook is ignored.
  const step = phase => {
    details.phase = phase;
    if (deps.onPhase) try { deps.onPhase(phase); } catch { /* progress is best effort */ }
  };
  const progress = orderedProgress(deps);
  // Live data volume for the status screen: numbers only (bytes read from the source, files done), sampled every few
  // seconds while the copy runs. Best effort: a failure here never touches the copy.
  const live = { dbBytes: () => 0, skippedBytes: 0, objects: [0, null], parallel: null, dbDone: false, restoreBytes: 0, restoreTotal: null };
  const sampler = deps.onTransfer ? createTransferSampler({
    read: () => ({ bytesDone: live.dbBytes() + (details.storageBytes || 0) + live.skippedBytes, objectsDone: live.objects[0], objectsTotal: live.objects[1], databaseDone: live.dbDone,
      ...(live.restoreTotal !== null ? { restoreDone: live.restoreBytes, restoreTotal: live.restoreTotal } : {}),
      ...(live.parallel ? { parallelism: live.parallel.limit, parallelismEvent: live.parallel.last.kind, parallelismFrom: live.parallel.last.from } : {}) }),
    emit: deps.onTransfer, intervalMs: deps.transferIntervalMs }) : null;
  let realCount = false; // true once the real file step reports: the early preview below must never overwrite it
  const countObject = (n, N) => { realCount = true; live.objects = [n, N]; progress.object(n, N); };

  /**
   * Replace only: plan the clean, read the destination's inventory and run every refusal (clean_auth_referenced,
   * protected schema). Read-only on the destination; writes only the local script. Returns null when not replacing.
   */
  const prepareReplace = async (backupPath, open = null) => {
    if (!cleanTarget) return null;
    const cleanPlan = replacePlan(await planTargetClean(backupPath, { open }));
    const inventory = await (deps.cleanInventory || cleanInventory)(options.target.dbUrl, cleanPlan);
    // Full: the destination becomes an exact copy, so user schemas the source does not have are dropped too
    // (owned, non-system only; Supabase's own schemas are never dropped).
    const script = cleanTargetSql(cleanPlan, inventory, { full: true });
    const scriptPath = join(dst, 'clean-target.sql');
    await writeFile(scriptPath, script.sql, { mode: 0o600, flag: 'wx' });
    details.clean = { schemas: cleanPlan.schemas.length, authTables: cleanPlan.authTables.length,
      pgmqTables: cleanPlan.pgmqTables.length, ...script.counts };
    return { script, scriptPath };
  };

  /**
   * Load the backup. Replace (prepared): the clean script and the backup run in ONE transaction, so any failure, even
   * at the last row, rolls back everything and the destination stays exactly as it was. No fallback: if Postgres runs
   * out of lock slots, the copy stops with restore_lock_exhausted and nothing changed. A replace retries the same single
   * transaction on a deadlock (up to 3 attempts), never statement by statement. A blank destination ('auto')
   * may still fall back to statement by statement (there is nothing on it to lose).
   */
  const restorePhase = async (backupPath, { prepared = null, open = null } = {}) => {
    step('restore');
    const restoreOrDiagnose = async (transaction, extra = {}) => {
      try { return await restore(options.target.dbUrl, backupPath, { transaction, ...(open ? { input: countRestoreBytes(open()) } : {}),
        ...(options.markTarget ? { mark: options.markTarget } : {}), ...extra }); } catch (error) {
        const diagnostic = error?.diagnostic;
        const exitCode = Number.isInteger(error?.exitCode) ? error.exitCode : null;
        // The only --command in a restore is the destination label (markTargetSql), so an error without a file line is it.
        if (diagnostic) details.failure = diagnostic.inClean
          ? failureRecord('clean', diagnostic, prepared?.script.kinds.get(diagnostic.line), exitCode)
          : failureRecord('restore', diagnostic, diagnostic.inCommand ? 'COMMENT'
            : diagnostic.line ? await statementKindAt(backupPath, diagnostic.line, { open }).catch(() => null) : null, exitCode);
        else details.failure = { phase: 'restore', kind: 'UNKNOWN', exitCode };
        throw error;
      }
    };
    return timed(timings, 'restore', async () => {
      if (prepared) {
        if (restoreTransaction !== 'auto') {
          details.restoreTransaction = restoreTransaction === 'single' ? 'single_replace' : 'none_replace';
          return restoreOrDiagnose(restoreTransaction, { cleanScript: prepared.scriptPath });
        }
        // All-or-nothing: no statement-by-statement retry (restoreDatabase refuses a clean script outside 'single').
        details.restoreTransaction = 'single_replace';
        // A deadlock (40P01) rolled the whole transaction back, so the same single transaction is tried again (waits 2s, 5s).
        const waits = [2000, 5000];
        const pause = deps.sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
        for (let attempt = 1; ; attempt++) {
          details.restoreAttempts = attempt;
          try { return await restoreOrDiagnose('single', { cleanScript: prepared.scriptPath }); } catch (error) {
            if (error?.diagnostic?.sqlstate !== '40P01' || attempt > waits.length) throw error;
            details.failure = null;
            await pause(waits[attempt - 1]);
          }
        }
      }
      if (restoreTransaction !== 'auto') return restoreOrDiagnose(restoreTransaction);
      try {
        details.restoreTransaction = 'single';
        return await restoreOrDiagnose('single');
      } catch (error) {
        if (error?.code !== 'restore_lock_exhausted') throw error;
        // The single transaction rolled back, so the target is as it was before it: retry statement by statement.
        details.restoreTransaction = 'none_after_lock_exhaustion';
        return restoreOrDiagnose('none');
      }
    });
  };

  /**
   * Restore progress: counts the bytes of the backup the destination's psql has read (a number only, sent with the live
   * transfer samples). A pass-through: it changes nothing in the stream, and a read error on the source still reaches psql's input.
   */
  const countRestoreBytes = source => {
    live.restoreBytes = 0;
    const counter = new Transform({ transform(chunk, _encoding, done) { live.restoreBytes += chunk.length; done(null, chunk); } });
    source.once('error', error => counter.destroy(error));
    return source.pipe(counter);
  };

  /** After restore, before db_verify (both modes). */
  const routineFixupPhase = async () => {
    step('routine_fixup');
    const counts = await timed(timings, 'routine_fixup', async () => {
      try { return await (deps.routineFixup || routineFixup)(options.source.dbUrl, options.target.dbUrl); } catch (error) {
        // Same record as the restore step: the Postgres SQLSTATE, never message text or names. Without it a failed copy said only "routine_fixup_failed".
        const exitCode = Number.isInteger(error?.exitCode) ? error.exitCode : null;
        details.failure = failureRecord('routine_fixup', error?.diagnostic, null, exitCode) || { phase: 'routine_fixup', kind: 'UNKNOWN', exitCode };
        throw error;
      }
    });
    details.routineFixup = { routines_cr_restored: counts.routines_cr_restored, acl_revokes: counts.acl_revokes };
  };

  const countRows = deps.rowCounts || tableRowCounts;
  // Names and hashes for the durable run record: kept apart from `details`, which reaches the private log.
  const manifestData = { objects: [], tables: [], complete: false };
  // Names and hashes of the platform-schema extras the source held (platform-extras.mjs), compared in db_verify; never logged.
  let extrasInventory = null;
  const grants = deps.grantInventory || grantInventory;
  /** For the run record: were the source reads one moment, or separate (this source could not share a snapshot)? */
  const noteDump = dumped => { if (typeof dumped?.sharedSnapshot === 'boolean') details.sharedSnapshot = dumped.sharedSnapshot; };
  /** Source grants read with the dump (read-only), compared in db_verify. */
  const startSourceGrants = () => {
    const promise = grants(options.source.dbUrl);
    promise.catch(() => {}); // awaited in db_verify
    return promise;
  };
  /**
   * Source counts: when the verified dump carries its data section (SET session_replication_role = replica;
   * or pgmq COPY blocks), ordinary tables (relkind 'r') are counted directly from the verified dump's COPY
   * stream so active live-production writes on the source during the copy NEVER cause false db_verify
   * row-count mismatches. Any remaining tables (e.g. partitioned parents 'p', or mock/non-COPY dumps)
   * fall back to read-only SELECT count(*) against the source.
   */
  const excludeDataKeys = new Set(excludeDataPairs.map(([schema, name]) => relKey(schema, name)));
  const startSourceCounts = (sourceRelations, excludedRelations, dumpSnapshot = null, dumpedMeta = null) => {
    const tables = countedTables(sourceRelations, excludedRelations);
    if (dumpMode === 'schema-only') {
      return { tables, source: 'schema_only', promise: Promise.resolve(tables.map(() => 0)) };
    }
    const kindByKey = new Map(sourceRelations.map(([s, n, k]) => [relKey(s, n), k]));
    const useSnapshot = Boolean(dumpSnapshot?.hasDataSection);
    const full = tables.map(() => 0);
    const toCount = [];
    const indexMap = [];
    tables.forEach((t, i) => {
      const key = relKey(t[0], t[1]);
      if (excludeDataKeys.has(key)) return;
      if (useSnapshot) {
        if (t[0] === 'pgmq' && t[1] === 'meta' && Number.isSafeInteger(dumpedMeta?.pgmq?.queues)) {
          full[i] = dumpedMeta.pgmq.queues;
          return;
        }
        const kind = kindByKey.get(key);
        // No block in the dump (an extension's own table): counted on the source, never assumed empty.
        if (kind === 'r' && dumpSnapshot.counts.has(key) && !(t[0] === 'pgmq' && t[1] === 'meta')) {
          full[i] = dumpSnapshot.counts.get(key);
          return;
        }
      }
      toCount.push(t);
      indexMap.push(i);
    });
    const started = performance.now();
    const promise = (async () => {
      try {
        const counted = toCount.length ? await countRows(options.source.dbUrl, toCount) : [];
        indexMap.forEach((origIdx, j) => { full[origIdx] = counted[j]; });
        return full;
      } finally { timings.source_counts = Math.round(performance.now() - started); }
    })();
    promise.catch(() => {}); // awaited in db_verify; a failure before then must not go unhandled
    const source = useSnapshot ? (toCount.length ? 'dump_snapshot_hybrid' : 'dump_snapshot') : 'live_source';
    return { tables, source, promise };
  };

  const dbVerifyPhase = async (sourceRelations, excludedRelations, sourceCounts, sourceGrants) => {
    step('db_verify');
    const database = await timed(timings, 'db_verify', async () => {
      const targetRelations = await relations(options.target.dbUrl);
      const compared = compareRelations(sourceRelations, targetRelations, excludedRelations);
      // Only tables present on both sides are counted; a missing one is already a relation mismatch.
      const present = new Set(targetRelations.filter(([, , kind]) => COUNTED_KINDS.includes(kind)).map(([schema, name]) => relKey(schema, name)));
      const both = sourceCounts.tables.map((table, i) => [table, i]).filter(([[schema, name]]) => present.has(relKey(schema, name)));
      const tables = both.map(([table]) => table);
      const [sourceAll, dest, grantsBefore, grantsAfter] = await Promise.all([sourceCounts.promise,
        tables.length ? countRows(options.target.dbUrl, tables) : [], sourceGrants, grants(options.target.dbUrl)]);
      manifestData.tables = tables.map(([schema, name], i) => ({ schema, name, source: sourceAll[both[i][1]], destination: dest[i] }));
      // Triggers, policies, cron jobs and migration history the source held: every one must be on the destination.
      const extras = extrasInventory ? compareExtras(extrasInventory, await (deps.extrasInventory || readDestinationExtras)(options.target.dbUrl)) : null;
      return { ...compared, rows: compareRowCounts(tables, both.map(([, i]) => sourceAll[i]), dest),
        grants: compareGrants(grantsBefore, grantsAfter), ...(extras ? { extras } : {}) };
    });
    details.database = database;
    return database;
  };
  const dbMatches = database => database.missing === 0 && database.unexpected === 0 && database.rows?.mismatched === 0
    && database.grants?.missing === 0 && (!database.extras || database.extras.missing === 0);
  const recordRestore = restored => {
    if (details.owners && Number.isSafeInteger(restored?.ownerSkips)) details.owners.skipped = restored.ownerSkips;
    if (Number.isSafeInteger(restored?.grantSkips)) details.grantSkips = restored.grantSkips;
    if (restored?.extraSkips && details.extras) details.extras = { ...details.extras, skipped: { ...restored.extraSkips } };
  };

  /**
   * Streaming mode: dump → (zstd) → chunks → copiers → verify → in order →
   * (unzstd) → single backup.sql, while Storage objects copy whole in
   * parallel. The DB path (clean, restore, db_verify) follows the dump.
   */
  const streamingCopy = async () => {
    details.mode = 'streaming';
    if (maxDumpBytes !== null || deps.destinationRoom) {
      // Byte cap: refuse before reading anything when the source is already larger. The dump stream
      // enforces the same cap again in case the database grows during the copy.
      step('size_check');
      const size = await (deps.databaseSize || databaseSize)(options.source.dbUrl);
      if (maxDumpBytes !== null && !Number.isSafeInteger(size)) fail('db_size_unknown');
      if (maxDumpBytes !== null && size > maxDumpBytes) fail('byte_cap_exceeded');
      // Room at the destination (deps.destinationRoom returns a bounded code, or null when it fits or cannot be read): still
      // before anything is dumped or written, so a refusal leaves the destination untouched.
      if (deps.destinationRoom && Number.isSafeInteger(size)) { const code = await deps.destinationRoom(size); if (code) fail(code); }
    }
    // The backup rests on the runner's disk encrypted with a key that exists only in this run's memory.
    const backupPath = join(dst, 'backup.sql.sealed');
    const fileKey = newFileKey();
    const openBackup = () => openSealedFile(backupPath, fileKey);
    // Every copy: files wait until the database was loaded in one transaction (with the PortaBase label) AND matches
    // the source. A refused or failed database step leaves every destination file untouched (2026-11-09, cp-68e1bbbc:
    // 2.27 GB of files were uploaded after the database side had refused). On a first copy this also means a failed
    // copy never leaves files in a destination that carries no label (which would block every later copy).
    let openGate, closeGate;
    const gate = new Promise((resolve, reject) => { openGate = resolve; closeGate = reject; });
    gate.catch(() => {});
    const notStarted = () => closeGate(Object.assign(new Error('storage_not_started'), { code: 'storage_not_started' }));
    const dbPath = async () => {
      try { return await dbPathInner(); } catch (error) { notStarted(); throw error; }
    };
    const dbPathInner = async () => {
      step('dump_stream');
      const { dumped, digest } = await timed(timings, 'dump_stream', () => streamDump(backupPath, fileKey));
      progress.dumpDone();
      // The backup is proven complete before anything on the destination is touched: every dump part finished with
      // its completion marker (dumpDatabase), the rebuilt SQL matched what the source produced (streamDump), and now
      // the encrypted file reads back block by block, end marker included, to the same size and SHA-256.
      step('backup_check');
      const dumpSnapshot = await timed(timings, 'backup_check', () => checkSealedBackup(openBackup, digest, dumped?.backupEnd));
      noteDump(dumped);
      const sourceRelations = await timed(timings, 'inventory', () => relations(options.source.dbUrl));
      const excludedRelations = [...excludePairs, ...(dumped?.excludedRelations || [])];
      details.excluded = { tables: excludePairs.length, prunedObjects: dumped?.prunedObjects || 0 };
      const sourceCounts = startSourceCounts(sourceRelations, excludedRelations, dumpSnapshot, dumped);
      const sourceGrants = startSourceGrants();
      if (dumped?.owners) details.owners = { ...dumped.owners };
      if (dumped?.pgmq) details.pgmq = { ...dumped.pgmq };
      if (dumped?.extras) details.extras = { ...dumped.extras };
      extrasInventory = dumped?.extrasInventory ?? null;
      const prepared = await prepareReplace(backupPath, openBackup);
      live.restoreTotal = Number.isSafeInteger(details.backupCheck?.bytes) ? details.backupCheck.bytes : null;
      recordRestore(await restorePhase(backupPath, { prepared, open: openBackup }));
      await routineFixupPhase();
      const database = await dbVerifyPhase(sourceRelations, excludedRelations, sourceCounts, sourceGrants);
      if (dbMatches(database)) { live.dbDone = true; openGate(); } else notStarted();
      return database;
    };
    // The walk of the Storage API builds the file list, so it is checked against Supabase's own records.
    const checkListing = options.checkListing === true;
    const listingStart = checkListing ? await (deps.sourceClock || sourceClock)(options.source.dbUrl) : null;
    // The screen's file count, before the database even finishes: a read-only listing of the source, best effort. The real
    // listing (after the database matched) replaces it.
    if (sampler && options.probeObjects !== false) {
      (async () => {
        try {
          const { buckets, objects } = await listIncludedObjects({ reader, excludeBuckets, excludeObjects });
          if (!realCount && live.objects[1] === null) live.objects = [live.objects[0], objects.length];
          // A continuation (replace + skip files already there): also list the destination now, read-only, and count the files
          // already in place, so the screen starts at "9,343 of 9,345" instead of 0. A preview only: the real comparison after the
          // restore decides what is skipped and replaces this number. Best effort; a failure leaves the count to appear later.
          if (cleanTarget && onlyChanged) {
            const plan = await planStorageSync({ writer, buckets, objects, excludeBuckets, excludeObjects, retry: deps.retry, skipUnchanged: true });
            if (!realCount) { live.objects = [plan.unchanged.length, objects.length]; live.skippedBytes = plan.unchanged.reduce((sum, o) => sum + (o.size || 0), 0); }
          }
        } catch { /* the count appears later, from the real listing */ }
      })();
    }
    const storagePath = async () => {
      await gate;
      // Files get what is left of the cap after the database, counted exactly as billing counts it (bytes.dumpRaw + bytes.storage).
      // Files already in place (skipUnchanged) move no bytes and are not counted. The database is loaded and matched by now.
      let byteBudget = null;
      if (maxDumpBytes !== null) {
        const dbBilled = details.dumpStream?.rawBytes;
        if (!Number.isSafeInteger(dbBilled)) fail('db_size_unknown');
        byteBudget = Math.max(0, maxDumpBytes - dbBilled);
      }
      return timed(timings, 'storage_stream', () => streamStorage({ reader, writer, spoolDir: join(stage, 'spool'), byteBudget,
        copiers, perLane, maxAttempts, excludeBuckets, excludeObjects, retry: deps.retry, onObject: countObject,
        adaptive: options.adaptive === false ? false : { start: 12, min: 2, max: 32, ...(options.adaptive || {}) },
        onConcurrency: stats => { live.parallel = stats; },
        sync: cleanTarget, skipUnchanged: cleanTarget && onlyChanged,
        onSkippedBytes: bytes => { live.skippedBytes = bytes; },
        onBytes: size => { details.storageBytes = (details.storageBytes || 0) + size; } }));
    };
    const [db, storage] = await Promise.allSettled([dbPath(), storagePath()]);
    if (db.status === 'fulfilled' && storage.status === 'rejected' && storage.reason?.code === 'storage_not_started') {
      // The database was replaced but did not match the source: files were deliberately left untouched.
      details.storage = { notStarted: true };
      details.reason = 'db_mismatch';
      return { verified: false, mismatched: 1 };
    }
    // A Storage failure is never hidden behind a DB success (or a DB failure): record its own code.
    if (storage.status === 'rejected' && storage.reason?.code !== 'storage_not_started') {
      details.storageError = safeErrorCode(storage.reason, 'storage_failed');
      details.storageReason = storageReason(storage.reason);
      { const diag = storageDiag(storage.reason); if (diag) details.storageDiag = diag; }
    }
    if (db.status === 'rejected') throw db.reason;
    if (storage.status === 'rejected') { step('storage_stream'); throw storage.reason; }
    if (storage.value.budgetStopped) {
      // The transfer budget ran out during the files: the database matched and the files uploaded so far stay. Nothing was
      // verified or deleted on the destination. Counts only; billing carries the bytes actually moved (bytes.storage).
      step('storage_stream');
      details.storageBytes ??= 0;
      const unchanged = storage.value.changes?.unchanged ?? 0;
      details.storage = { objects: unchanged + storage.value.uploaded, total: storage.value.objects, uploaded: storage.value.uploaded,
        ...(storage.value.concurrency ? { concurrency: storage.value.concurrency } : {}),
        ...(storage.value.changes ? { changes: storage.value.changes } : {}) };
      details.error = 'transfer_budget_reached';
      details.reason = 'transfer_budget_reached';
      return { verified: false, mismatched: 1 };
    }
    details.storage = { objects: storage.value.objects, rounds: storage.value.rounds, extras: storage.value.extras,
      ...(storage.value.concurrency ? { concurrency: storage.value.concurrency } : {}),
      ...(storage.value.changes ? { changes: storage.value.changes } : {}) };
    manifestData.objects = storage.value.index.objects;
    let listingOk = true;
    if (checkListing) {
      let recorded;
      try { recorded = await (deps.sourceObjectNames || sourceObjectNames)(options.source.dbUrl, listingStart); } catch (error) {
        // Which check failed and how (exit status and a fixed class word, never psql's text), so the run log says why.
        details.listingFailure = { check: 'source_object_names', code: typeof error?.code === 'string' ? error.code : null, ...(error?.diag || {}) };
        throw error;
      }
      const missing = unlistedObjects(recorded, storage.value.index, { excludeBuckets, excludeObjects });
      details.listing = { recorded: recorded.length, listed: storage.value.objects, missing };
      listingOk = missing === 0;
    }
    // Final drift check stays last.
    step('verify');
    const final = await timed(timings, 'verify', () => verifyStorage({ writer, index: storage.value.index, copiers }));
    details.finalSlotsMismatched = final.slotsMismatched;
    details.storageExtras = final.extras;
    const database = db.value;
    const dbOk = dbMatches(database);
    details.reason = !listingOk ? 'storage_listing_incomplete' : !(storage.value.ok && final.ok) ? 'storage_mismatch' : !dbOk ? 'db_mismatch' : null;
    manifestData.complete = listingOk && storage.value.ok && final.ok && dbOk;
    return { verified: listingOk && storage.value.ok && final.ok && dbOk,
      mismatched: final.slotsMismatched + (storage.value.ok ? 0 : 1) + (dbOk ? 0 : 1) + (listingOk ? 0 : 1) };
  };

  /** The dump as a stream: compress, chunk, send, verify, reorder, decompress into backupPath. */
  const streamDump = async (backupPath, fileKey) => {
    const codec = dumpCompress === 'zstd' ? (deps.zstdCodec !== undefined ? deps.zstdCodec : detectZstd()) : null;
    if (dumpCompress === 'zstd' && !codec) fail('zstd_unavailable');
    const hashing = (cap = null) => {
      const sha256 = createHash('sha256'); let size = 0;
      const stream = new Transform({ transform(chunk, _enc, done) {
        size += chunk.length;
        // Byte cap (the account's remaining allowance): stop reading the source once it is exceeded.
        if (cap !== null && size > cap) return done(Object.assign(new Error('byte_cap_exceeded'), { code: 'byte_cap_exceeded' }));
        sha256.update(chunk); done(null, chunk);
      } });
      return { stream, size: () => size, result: () => ({ size, sha256: sha256.digest('hex') }) };
    };
    const raw = hashing(maxDumpBytes), restored = hashing();
    live.dbBytes = () => raw.size();
    const compressor = codecStream({ compress: dumpCompress, codec, level: zstdLevel }, 'compress');
    const decompressor = codecStream({ compress: dumpCompress, codec, level: zstdLevel }, 'decompress');
    const fileOut = createWriteStream(backupPath, { flags: 'wx', mode: 0o600 });
    const stopAll = () => {
      for (const stream of [raw.stream, restored.stream, fileOut]) stream.destroy();
      compressor.destroy?.(); decompressor.destroy?.();
    };
    let firstError = null;
    const watch = promise => promise.catch(error => { if (!firstError) { firstError = error; stopAll(); } throw error; });
    const dumpRun = watch(dump(options.source.dbUrl, raw.stream, { excludeTables, excludeTableData, dumpMode, dumpTimeoutMs, workDir: stage, onProgress: progress.dump }));
    const transfer = watch(streamChunks({ source: compressor.output, sink: decompressor.input, transport, copiers, chunkBytes,
      maxAttempts, afterPut: deps.afterPut }));
    const settled = await Promise.allSettled([dumpRun, transfer,
      watch(pipeline(raw.stream, compressor.input)), watch(pipeline(decompressor.output, restored.stream, sealingStream(fileKey), fileOut)),
      watch(compressor.done), watch(decompressor.done)]);
    const failed = firstError || settled.find(result => result.status === 'rejected')?.reason;
    if (failed) {
      // Partial counts so a failed copy is still metered for the bytes it read.
      details.dumpStream = { compress: dumpCompress, partial: true, rawBytes: raw.size(), compressedBytes: null };
      throw failed;
    }
    const moved = settled[1].value, before = raw.result(), after = restored.result();
    details.dumpStream = { compress: dumpCompress, codec, level: dumpCompress === 'zstd' ? zstdLevel : null,
      rawBytes: before.size, compressedBytes: moved.sent.size, chunks: moved.chunks, resent: moved.resent };
    // Both ends must agree: compressed bytes sent == received, and the rebuilt SQL == what the dump wrote.
    if (!moved.ok || before.size !== after.size || before.sha256 !== after.sha256) fail('dump_stream_mismatch');
    details.archiveMatch = true;
    return { dumped: settled[0].value, digest: before };
  };

  /** Read the encrypted backup back from disk: every block authentic, the end marker present, same size and SHA-256. */
  const checkSealedBackup = async (open, digest, expectedEnd = null) => {
    const sha256 = createHash('sha256'); let size = 0;
    const counter = createDumpRowCounter();
    try {
      for await (const block of open()) { size += block.length; sha256.update(block); counter.write(block); }
    } catch (error) { if (error?.code) throw error; fail('backup_check_failed'); }
    if (size !== digest.size || sha256.digest('hex') !== digest.sha256) fail('backup_check_mismatch');
    const snapshot = counter.finish();
    const endLine = checkBackupEnd(snapshot, expectedEnd);
    details.backupCheck = { bytes: size, ok: true, structure: 'ok', endLine, ...(snapshot.hasDataSection ? { snapshotTables: snapshot.counts.size } : {}) };
    return snapshot;
  };

  let summary = { verified: false, mismatched: 1 };
  try {
    await mkdir(join(src, 'storage'), { recursive: true, mode: 0o700 });
    await mkdir(dst, { recursive: true, mode: 0o700 });
    const archiveCopy = async () => {
      // Load + decrypt the previous manifest inside the runner, before any work.
      // It stays in this scope: never in details, logs, results or telemetry.
      const previous = deps.locker ? await timed(timings, 'locker_read', () => deps.locker.readManifest()) : null;
      const differential = Boolean(options.savings && previous);
      details.mode = differential ? 'savings' : 'full';

      step('dump');
      const backupPath = join(src, 'backup.sql');
      const dumped = await timed(timings, 'dump', () => dump(options.source.dbUrl, backupPath, { excludeTables, excludeTableData, dumpMode, dumpTimeoutMs, workDir: stage, onProgress: progress.dump }));
      progress.dumpDone();
      // Source relation set taken with the dump, so later source changes cannot fail the comparison.
      noteDump(dumped);
      const readBack = await countDumpFileRows(backupPath).catch(error => { if (dumped?.backupEnd) throw error; return null; });
      if (readBack) details.backupCheck = { ok: true, structure: 'ok', endLine: checkBackupEnd(readBack, dumped?.backupEnd) };
      const dumpSnapshot = dumpMode === 'schema-only' ? null : readBack;
      const sourceRelations = await timed(timings, 'inventory', () => relations(options.source.dbUrl));
      const excludedRelations = [...excludePairs, ...(dumped?.excludedRelations || [])];
      details.excluded = { tables: excludePairs.length, prunedObjects: dumped?.prunedObjects || 0 };
      const sourceCounts = startSourceCounts(sourceRelations, excludedRelations, dumpSnapshot, dumped);
      const sourceGrants = startSourceGrants();
      if (dumped?.owners) details.owners = { ...dumped.owners };
      if (dumped?.pgmq) details.pgmq = { ...dumped.pgmq };
      if (dumped?.extras) details.extras = { ...dumped.extras };
      extrasInventory = dumped?.extrasInventory ?? null;

      step('storage_stage');
      const staged = await timed(timings, 'storage_stage', async () => {
        // Both keys checked (read-only) before staging, so a refused destination key fails here, not after the restore.
        await preflightStorage({ reader, writer, retry: deps.retry });
        return stageStorage({ reader, storageDir: join(src, 'storage'), copiers,
          perLane, excludeBuckets, excludeObjects, previous: differential ? previous.objects : null, retry: deps.retry, onObject: countObject });
      });
      details.objects = { total: staged.index.objects.length, inArchive: staged.changed, unchanged: staged.unchanged };

      step('archive');
      const archivePath = join(stage, 'archive.tar');
      await timed(timings, 'archive', () => packArchive(src, archivePath));

      step('split');
      const plan = await timed(timings, 'split', () => planChunks(archivePath, chunkBytes));
      details.archive = { bytes: plan.size, chunks: plan.chunks.length, copiers };

      step('transfer');
      const sent = await timed(timings, 'transfer', () => transferChunks({ archivePath, plan, transport, copiers, maxAttempts,
        afterSend: deps.afterSend }));
      details.transfer = { rounds: sent.rounds, mismatched: sent.mismatched.length };
      if (!sent.ok) fail('chunk_mismatch');

      step('reassemble_verify');
      const received = join(dst, 'archive.tar');
      const whole = await timed(timings, 'reassemble_verify', () => reassemble({ plan, transport, outPath: received }));
      details.archiveMatch = whole.ok;
      if (!whole.ok) fail('archive_digest_mismatch');
      await transport.clear?.();
      const unpacked = await timed(timings, 'unpack', () => unpackArchive(received, join(dst, 'unpacked')));
      await rm(received, { force: true });

      const prepared = await prepareReplace(unpacked.backupPath);
      recordRestore(await restorePhase(unpacked.backupPath, { prepared }));
      await routineFixupPhase();
      const database = await dbVerifyPhase(sourceRelations, excludedRelations, sourceCounts, sourceGrants);

      if (cleanTarget) {
        // Replace: files are touched only after the database was replaced and matches the source.
        if (!dbMatches(database)) {
          details.storage = { notStarted: true };
          details.reason = 'db_mismatch';
          return { verified: false, mismatched: 1 };
        }
        step('storage_clear');
        const cleared = await timed(timings, 'storage_clear', () => (deps.clearStorage || clearStorage)({ writer, retry: deps.retry }));
        details.clean.storageBuckets = cleared.buckets;
        details.clean.storageObjects = cleared.objects;
      }
      step('storage');
      const fromLocker = deps.locker ? object => deps.locker.getObject(object.id) : null;
      const storage = await timed(timings, 'storage', () => restoreStorage({ writer, storageDir: unpacked.storageDir,
        index: unpacked.index, copiers, perLane, maxAttempts, fromLocker, retry: deps.retry }));
      details.storage = { rounds: storage.rounds, extras: storage.extras };

      // Final drift check stays last: nothing writes after it except the locker.
      step('verify');
      const final = await timed(timings, 'verify', () => verifyStorage({ writer, index: unpacked.index, copiers }));
      details.finalSlotsMismatched = final.slotsMismatched;
      // Destination-only objects ("extras") are reported privately, never deleted, and never fail the copy.
      details.storageExtras = final.extras;
      const dbOk = dbMatches(database);
      details.reason = !(storage.ok && final.ok) ? 'storage_mismatch' : !dbOk ? 'db_mismatch' : null;
      const outcome = { verified: whole.ok && storage.ok && final.ok && dbOk,
        mismatched: final.slotsMismatched + (storage.ok ? 0 : 1) + (dbOk ? 0 : 1) };

      if (deps.locker && outcome.verified) {
        step('locker');
        const backupPlan = await planChunks(backupPath, chunkBytes);
        details.locker = await timed(timings, 'locker', () => recordToLocker({ locker: deps.locker, previous, backupPath,
          backupPlan, archivePlan: plan, index: staged.index, storageDir: join(src, 'storage'), retainUntil: options.retainUntil }));
      }
      return outcome;
    };
    summary = streaming ? await streamingCopy() : await archiveCopy();
    // A budget stop keeps the storage phase on the result (it ended in the files, not at the end).
    if (details.error !== 'transfer_budget_reached') step('done');
  } catch (error) {
    details.error = safeErrorCode(error, 'copy_failed');
    if (details.error === 'dump_table_missing') details.dumpTablesMissing = error.missing;
    if (isStorageFailure(error, details.phase)) {
      // Private fine code (console key hint) + the fixed summary reason; error becomes the reason.
      details.storageError ??= safeErrorCode(error, 'storage_failed');
      details.storageReason ??= storageReason(error);
      { const diag = storageDiag(error); if (diag && !details.storageDiag) details.storageDiag = diag; }
      details.error = details.storageReason;
    }
    summary = { verified: false, mismatched: 1 };
  } finally {
    sampler?.stop();
    if (!options.keepStage) await rm(stage, { recursive: true, force: true }).catch(() => {});
  }
  const result = publicCopyResult(summary);
  await log({ event: 'md5_fanout_copy', result: result.verification, timings, details });
  // Names go only to this callback, which seals them: never into the run output, logs or telemetry.
  deps.onManifest?.(manifestData);
  return { result, timings, details };
}

const list = value => parseSelectionList(value || '');

/** Environment-only configuration. Secrets are read here and nowhere else. */
export function configFromEnv(env = process.env) {
  const target = env.PORTABASE_TARGET_SUPABASE_URL || '';
  const confirm = env.PORTABASE_FANOUT_CONFIRM_TARGET || '';
  if (confirm && !(() => { try { return new URL(target).hostname.split('.')[0] === confirm; } catch { return false; } })()) {
    fail('target_confirmation_mismatch');
  }
  return {
    stageDir: env.PORTABASE_FANOUT_STAGE_DIR,
    copiers: env.PORTABASE_FANOUT_COPIERS || DEFAULT_COPIERS,
    chunkBytes: env.PORTABASE_FANOUT_CHUNK_BYTES || DEFAULT_CHUNK_BYTES,
    maxAttempts: env.PORTABASE_FANOUT_MAX_ATTEMPTS ? Number(env.PORTABASE_FANOUT_MAX_ATTEMPTS) : DEFAULT_MAX_ATTEMPTS,
    perLane: env.PORTABASE_FANOUT_PER_LANE ? Number(env.PORTABASE_FANOUT_PER_LANE) : 1,
    ...(env.PORTABASE_FANOUT_ADAPTIVE === '0' ? { adaptive: false } : {}),
    excludeTables: list(env.PORTABASE_FANOUT_EXCLUDE_TABLES),
    excludeBuckets: list(env.PORTABASE_FANOUT_EXCLUDE_BUCKETS),
    excludeObjects: list(env.PORTABASE_FANOUT_EXCLUDE_OBJECTS),
    savings: env.PORTABASE_LOCKER_SAVINGS === '1',
    // Clean destination first: only an explicit '1' enables it (runner config, never the job payload).
    cleanTarget: env.PORTABASE_FANOUT_CLEAN_TARGET === '1',
    // auto (default): one transaction; a blank destination falls back to statement-by-statement on lock exhaustion, a replace never does.
    restoreTransaction: env.PORTABASE_FANOUT_RESTORE_TRANSACTION || 'auto',
    // Streaming mode (opt-in): objects copied whole, dump compressed + chunked as it is written.
    streaming: env.PORTABASE_FANOUT_STREAMING === '1',
    dumpCompress: env.PORTABASE_FANOUT_DUMP_COMPRESS || DEFAULT_DUMP_COMPRESS,
    zstdLevel: env.PORTABASE_FANOUT_ZSTD_LEVEL || DEFAULT_ZSTD_LEVEL,
    confirmTarget: confirm || null,
    // Subscription end is an input from the runner's private config, not read from billing.
    retainUntil: env.PORTABASE_LOCKER_SUBSCRIPTION_END
      ? retentionUntil(env.PORTABASE_LOCKER_SUBSCRIPTION_END, { graceDays: env.PORTABASE_LOCKER_RETENTION_GRACE_DAYS || 0 })
      : null,
    source: { dbUrl: env.SUPABASE_DB_URL, storageUrl: env.SUPABASE_URL, storageKey: env.SUPABASE_SERVICE_ROLE_KEY },
    target: { dbUrl: env.PORTABASE_TARGET_DB_URL, storageUrl: target,
      storageKey: env.PORTABASE_TARGET_SERVICE_ROLE_KEY || env.PORTABASE_TARGET_SECRET_KEY },
  };
}

async function metadataAccessToken(fetchImpl = globalThis.fetch) {
  let response;
  try { response = await fetchImpl('http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
    { headers: { 'Metadata-Flavor': 'Google' }, redirect: 'error' }); } catch { fail('locker_token_unavailable'); }
  if (!response.ok) fail('locker_token_unavailable');
  return (await response.json()).access_token;
}

/** Locker from env; null when PORTABASE_LOCKER is unset/off (the default). */
export function lockerFromEnv(env = process.env) {
  const mode = env.PORTABASE_LOCKER || 'off';
  if (mode === 'off') return null;
  const backend = mode === 'local' ? createLocalLockerBackend(env.PORTABASE_LOCKER_DIR)
    : mode === 'gcs' ? createGcsLockerBackend({ bucket: env.PORTABASE_LOCKER_GCS_BUCKET, getAccessToken: () => metadataAccessToken() })
      : fail('invalid_locker_mode');
  return createLocker({ backend, key: env.PORTABASE_LOCKER_KEY, projectRef: env.PORTABASE_PROJECT_REF });
}

/** Private JSONL operator log, only when PORTABASE_FANOUT_PRIVATE_LOG names an absolute runner path. */
export function privateLogFromEnv(env = process.env) {
  const path = env.PORTABASE_FANOUT_PRIVATE_LOG;
  if (!path) return null;
  assertStagePath(path);
  const { redact } = createRedactor({ env });
  return event => appendFile(path, `${redact(JSON.stringify({ at: new Date().toISOString(), ...event }))}\n`, { mode: 0o600 });
}

const isDirectRun = process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('cloud/runner/fanout-copy.mjs');
if (isDirectRun) {
  const { redact } = createRedactor({ env: process.env });
  (async () => {
    const options = configFromEnv();
    const run = await runFanoutCopy(options, { locker: lockerFromEnv(), privateLog: privateLogFromEnv() || undefined });
    const reason = copyFailureReason(run);
    console.log(redact(JSON.stringify({ ...run.result, ...(reason ? { error: reason } : {}) })));
    if (run.result.verification !== 'match') process.exitCode = 1;
  })().catch(error => {
    const code = typeof error?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) ? error.code : 'copy_failed';
    console.error(redact(JSON.stringify({ schemaVersion: 1, verification: 'fail', error: code })));
    process.exitCode = 1;
  });
}
