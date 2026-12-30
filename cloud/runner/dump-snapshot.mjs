/**
 * One consistent view of the source for the whole dump, and the checks that every table is really in it.
 *
 * - openSharedSnapshot: one read-only session exports its snapshot and stays open. pg_dump (--snapshot) and the copier's own
 *   reads (pgmq, platform extras) all read that same moment, so a change made during the dump cannot fall between them.
 * - DUMP_TABLES_SQL / missingTables: every ordinary application table must have a data block in the backup. pg_dump writes one
 *   even for an empty table, so a table without one was left out, which its "dump complete" line does not show.
 * - backupEndLine / checkBackupEnd: the joined backup.sql ends with its own line holding the table and row totals.
 *
 * Table names stay in the runner; only counts and fixed codes leave it.
 */
import { spawn } from 'node:child_process';
import { APP_SCHEMA_FILTER } from './routine-fixup.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/** pg_export_snapshot()'s own format, e.g. 00000003-0000001B-1. */
export const SNAPSHOT_ID = /^[0-9A-F]{4,16}-[0-9A-F]{4,16}-[0-9]{1,10}$/;
export const SNAPSHOT_OPEN_TIMEOUT_MS = 60_000;
/** Cloud networks drop a connection that has been silent for about 10 minutes; a big dump takes longer. */
export const SNAPSHOT_KEEPALIVE_MS = 60_000;

/** psql arguments that put the following --command into the shared snapshot (none without one). */
export function snapshotCommands(id) {
  if (!id) return [];
  if (!SNAPSHOT_ID.test(id)) fail('dump_snapshot_invalid');
  return ['--command', 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY', '--command', `SET TRANSACTION SNAPSHOT '${id}'`];
}

/**
 * Export a snapshot from a session that stays open until close(). Resolves { id, lost() (a promise), close() }, or null when this source
 * cannot share one (the caller then reads as before, and records that it did).
 */
export function openSharedSnapshot({ command, args, env, timeoutMs = SNAPSHOT_OPEN_TIMEOUT_MS, keepaliveMs = SNAPSHOT_KEEPALIVE_MS }) {
  return new Promise(resolve => {
    const child = spawn(command, args, { env, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
    let id = null, text = '', settled = false, closing = false, ended = false, beat = null, onAnswer = null;
    const exited = new Promise(done => {
      const end = () => { ended = true; clearInterval(beat); done(); };
      child.once('close', end); child.once('error', end);
    });
    // psql notices a dropped connection only when it next uses it, so ask: an answer means alive, an exit means lost.
    const lost = async () => {
      if (closing) return false;
      if (ended) return true;
      const answered = new Promise(done => { onAnswer = () => done(false); });
      child.stdin.write('SELECT 1;\n');
      return Promise.race([answered, exited.then(() => true), new Promise(done => setTimeout(done, 5000, true).unref?.())]);
    };
    const close = async () => {
      closing = true;
      clearInterval(beat);
      if (ended) return;
      child.stdin.end('ROLLBACK;\n');
      const kill = setTimeout(() => child.kill('SIGKILL'), 5000);
      await exited;
      clearTimeout(kill);
    };
    const settle = value => { if (settled) return; settled = true; clearTimeout(timer); resolve(value); };
    const timer = setTimeout(() => { child.kill('SIGKILL'); settle(null); }, timeoutMs);
    exited.then(() => settle(null));
    child.stdin.on('error', () => {}); // a session that ended early shows up in lost()
    child.stdout.on('data', chunk => {
      if (id) { onAnswer?.(); return; } // keep-alive answers
      text = `${text}${chunk}`.slice(-4096);
      const found = text.split('\n').slice(0, -1).map(line => line.trim()).find(line => SNAPSHOT_ID.test(line));
      if (!found) return;
      id = found;
      beat = setInterval(() => child.stdin.write('SELECT 1;\n'), keepaliveMs);
      beat.unref?.();
      settle({ id, lost, close });
    });
    // The idle timeout is lifted for this transaction only; the transaction is read-only.
    child.stdin.write('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL idle_in_transaction_session_timeout = 0;\nSELECT pg_export_snapshot();\n');
  });
}

/**
 * Ordinary tables pg_dump writes a data block for, as [schema, name]. Extension members are left out: pg_dump skips their rows
 * unless the extension asks for them. Partitioned parents (relkind p) hold no rows; their partitions are ordinary tables.
 */
export const DUMP_TABLES_SQL = `/* pb:dump-tables */ SELECT coalesce(json_agg(json_build_array(n.nspname, c.relname) ORDER BY n.nspname, c.relname), '[]')::text`
  + ` FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND (${APP_SCHEMA_FILTER})`
  + ` AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')`;

/** An unreadable or empty answer is an error: read as "no tables", it would switch the check off. */
export function parseDumpTables(text) {
  let rows;
  try { rows = JSON.parse(text); } catch { fail('dump_tables_unreadable'); }
  if (!Array.isArray(rows) || rows.some(row => !Array.isArray(row) || row.length !== 2 || row.some(v => typeof v !== 'string' || !v))) fail('dump_tables_unreadable');
  return rows;
}

const key = ([schema, name]) => JSON.stringify([schema, name]);

/** Expected tables without a data block. `left` are the tables left out on purpose (whole table, or only its rows). */
export function missingTables(expected, counts, left = []) {
  const skip = new Set(left.map(key));
  // A line break inside a name splits the COPY line, which the line-based reader cannot match.
  return expected.filter(table => !skip.has(key(table)) && !counts.has(key(table)) && !table.some(v => /[\r\n]/.test(v)));
}

const totals = counts => ({ tables: counts.size, rows: [...counts.values()].reduce((sum, n) => sum + n, 0) });
const END_LINE = /^-- portabase: end of backup tables=(\d{1,15}) rows=(\d{1,15})$/;

/** The last line of backup.sql (an SQL comment, so psql ignores it). */
export function backupEnd(counts) {
  const end = totals(counts);
  return { end, line: `-- portabase: end of backup tables=${end.tables} rows=${end.rows}\n` };
}

export function parseBackupEnd(line) {
  const m = END_LINE.exec(line);
  return m ? { tables: Number(m[1]), rows: Number(m[2]) } : null;
}

/**
 * The backup as read back: no table cut off, and the end line present with totals that match what was counted. `expected` is what
 * the dump said it wrote; without it (a capsule made before the end line existed) a missing line is accepted.
 */
export function checkBackupEnd(snapshot, expected = null) {
  if (snapshot.openCopyAtEnd) fail('backup_structure_invalid');
  if (!snapshot.end) { if (expected) fail('backup_structure_invalid'); return false; }
  const got = totals(snapshot.counts);
  for (const want of [snapshot.end, expected].filter(Boolean)) {
    if (want.tables !== got.tables || want.rows !== got.rows) fail('backup_structure_invalid');
  }
  return true;
}
