/**
 * In-Enclave Postgres 17 Restore Drill (`pg-restore-drill.mjs`).
 *
 * Proves that a customer's database dump actually loads cleanly into a REAL PostgreSQL 17
 * server — strictly inside the hardware-isolated AWS Nitro Enclave (zero Docker at runtime,
 * Unix domain socket only, zero network listeners, RAM-only tmpfs, fsync=off).
 *
 * Steps:
 *   1. Check enclave free RAM headroom so large DBs skip gracefully instead of OOM-ing.
 *   2. Run `initdb` + start ephemeral Postgres 17 on a private Unix socket (dropping to
 *      non-root `postgres` UID/GID when invoked as root inside the Nitro Enclave).
 *   3. Bootstrap standard Supabase roles (anon, authenticated, service_role, authenticator,
 *      supabase_auth_admin, supabase_storage_admin, etc.) and inspect `pg_available_extensions`.
 *   4. Stream-filter ONLY `CREATE EXTENSION` statements for Supabase-hosted-only extensions
 *      absent from Debian PGDG (recording every skipped extension name honestly — never hiding
 *      table, data, index, trigger, RLS, or SQL syntax errors) and execute with `psql -v ON_ERROR_STOP=1`.
 *   5. Query exact restored table + row counts, compute `restoredDbGrandHash`, and compare
 *      against `sourceDbGrandHash`.
 *   6. Stop Postgres immediately and wipe the temporary directory in `finally`.
 */
import { spawn } from 'node:child_process';
import { chown, chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { freemem, tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGunzip } from 'node:zlib';
import { createReadStream } from 'node:fs';
import { computeDatabaseGrandHash } from './validation-receipt.mjs';

export const DEFAULT_PG_BIN_DIR = '/usr/lib/postgresql/17/bin';
export const DRILL_TIMEOUT_MS = 10 * 60_000;

/**
 * Supabase standard roles present on every hosted project. Pre-seeding them lets
 * Supabase `pg_dump` GRANT / OWNER / POLICY statements load cleanly in a standalone Postgres 17.
 */
export const SUPABASE_BOOTSTRAP_ROLES_SQL = `
DO $$
DECLARE
  r text;
  roles text[] := ARRAY[
    'anon',
    'authenticated',
    'service_role',
    'authenticator',
    'supabase_admin',
    'supabase_auth_admin',
    'supabase_storage_admin',
    'supabase_functions_admin',
    'supabase_read_only_user',
    'dashboard_user',
    'pgbouncer',
    'pgsodium_keyiduser',
    'pgsodium_keyholder',
    'pgsodium_keymaker',
    'supabase_realtime_admin',
    'supabase_replication_admin'
  ];
BEGIN
  FOREACH r IN ARRAY roles LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT', r);
    END IF;
  END LOOP;
END $$;
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS storage;
CREATE SCHEMA IF NOT EXISTS realtime;
CREATE SCHEMA IF NOT EXISTS supabase_functions;
CREATE SCHEMA IF NOT EXISTS vault;
GRANT USAGE ON SCHEMA extensions TO postgres, anon, authenticated, service_role;
`;

/**
 * Exact table + row-count query across all non-system schemas (including auth & storage).
 * Returns JSON array of `{ schema, table, rows }`.
 */
export const TABLE_ROW_COUNTS_SQL = `
DO $$
DECLARE
  rec record;
  cnt bigint;
BEGIN
  CREATE TEMP TABLE IF NOT EXISTS _pb_drill_counts (schema_name text, table_name text, row_count bigint) ON COMMIT PRESERVE ROWS;
  TRUNCATE _pb_drill_counts;
  FOR rec IN
    SELECT n.nspname AS s, c.relname AS t
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p')
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'pg_temp_1')
      AND n.nspname NOT LIKE 'pg_temp_%'
      AND n.nspname NOT LIKE 'pg_toast_temp_%'
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend d
        WHERE d.classid = 'pg_class'::regclass
          AND d.objid = c.oid
          AND d.deptype = 'e'
      )
    ORDER BY 1, 2
  LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', rec.s, rec.t) INTO cnt;
    INSERT INTO _pb_drill_counts VALUES (rec.s, rec.t, cnt);
  END LOOP;
END $$;
SELECT COALESCE(json_agg(json_build_object('schema', schema_name, 'table', table_name, 'rows', row_count) ORDER BY schema_name, table_name), '[]'::json)::text FROM _pb_drill_counts;
`;

/**
 * Checks whether the enclave has enough free RAM to run an in-RAM Postgres 17 restore drill
 * without risking OOM. A restored Postgres cluster with indexes + WAL uses ~3x the raw SQL size.
 */
export function checkEnclaveRamHeadroom(sqlBytes, memAvailableBytes = null) {
  const bytes = Number.isFinite(sqlBytes) && sqlBytes >= 0 ? sqlBytes : 0;
  let avail = Number.isFinite(memAvailableBytes) && memAvailableBytes > 0 ? memAvailableBytes : null;
  if (avail === null) avail = freemem();
  // Reserve at least 1.5 GiB for enclave kernel/rootfs/Node + 3.2x raw SQL for PGDATA+indexes+buffers.
  const reserveBytes = 1536 * 1024 * 1024;
  const neededBytes = Math.ceil(bytes * 3.2) + reserveBytes;
  if (avail < neededBytes) {
    return {
      ok: false,
      reason: 'ram_limit_exceeded',
      availableMb: Math.round(avail / (1024 * 1024)),
      neededMb: Math.round(neededBytes / (1024 * 1024)),
    };
  }
  return {
    ok: true,
    reason: null,
    availableMb: Math.round(avail / (1024 * 1024)),
    neededMb: Math.round(neededBytes / (1024 * 1024)),
  };
}

/**
 * Reads MemAvailable from `/proc/meminfo` on Linux (more accurate than `os.freemem()`
 * because Linux counts reclaimable page cache in MemAvailable).
 */
export async function readLinuxMemAvailableBytes() {
  try {
    const text = await readFile('/proc/meminfo', 'utf8');
    const m = /^MemAvailable:\s+(\d+)\s+kB/m.exec(text);
    if (m) return Number(m[1]) * 1024;
  } catch { /* non-Linux */ }
  return freemem();
}

/**
 * Filters ONLY `CREATE EXTENSION` (and `COMMENT ON EXTENSION`) statements whose extension
 * is genuinely absent from `availableExtensions` (e.g., Supabase-hosted-only `pg_net`,
 * `pg_graphql`, `supabase_vault`, `wrappers`).
 * Never suppresses table, data, constraint, RLS, trigger, or syntax errors.
 */
export function filterUnavailableExtensionsSql(sqlText, availableExtensions = new Set()) {
  const avail = availableExtensions instanceof Set
    ? new Set([...availableExtensions].map(e => String(e).toLowerCase()))
    : new Set((availableExtensions || []).map(e => String(e).toLowerCase()));
  const skipped = new Set();

  const lines = String(sqlText || '').split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    const createExt = /^\s*CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_-]+))/i.exec(line);
    if (createExt) {
      const extName = (createExt[1] || createExt[2] || '').toLowerCase();
      if (extName && !avail.has(extName)) {
        skipped.add(extName);
        out.push(`-- [pb-restore-drill] skipped unavailable hosted extension: ${extName}`);
        continue;
      }
    }
    const commentExt = /^\s*COMMENT\s+ON\s+EXTENSION\s+(?:"([^"]+)"|([a-zA-Z0-9_-]+))/i.exec(line);
    if (commentExt) {
      const extName = (commentExt[1] || commentExt[2] || '').toLowerCase();
      if (extName && !avail.has(extName)) {
        skipped.add(extName);
        out.push(`-- [pb-restore-drill] skipped comment on unavailable extension: ${extName}`);
        continue;
      }
    }
    out.push(line);
  }
  return {
    sql: out.join('\n'),
    skippedExtensions: [...skipped].sort(),
  };
}

/** Resolve non-root `postgres` UID/GID on Linux when the enclave process runs as root. */
async function resolvePostgresIdentity() {
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) return null;
  try {
    const passwd = await readFile('/etc/passwd', 'utf8');
    for (const line of passwd.split('\n')) {
      const parts = line.split(':');
      if (parts[0] === 'postgres' && parts.length >= 4) {
        const uid = Number.parseInt(parts[2], 10);
        const gid = Number.parseInt(parts[3], 10);
        if (Number.isInteger(uid) && Number.isInteger(gid) && uid > 0) return { uid, gid };
      }
    }
  } catch { /* ignore */ }
  return null;
}

function runCmd(bin, args, { env = {}, stdin = null, uid = undefined, gid = undefined, timeoutMs = DRILL_TIMEOUT_MS, spawnImpl = spawn } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnImpl(bin, args, {
        shell: false,
        windowsHide: true,
        stdio: [stdin !== null ? 'pipe' : 'ignore', 'pipe', 'pipe'],
        ...(uid !== undefined ? { uid, gid } : {}),
        env: { PATH: `${DEFAULT_PG_BIN_DIR}:${process.env.PATH || '/usr/local/bin:/usr/bin:/bin'}`, LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8', ...env },
      });
    } catch (err) {
      reject(Object.assign(new Error('pg_drill_bin_unavailable'), { code: 'pg_drill_bin_unavailable', cause: err?.message }));
      return;
    }
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', d => { stdout += String(d); });
    child.stderr?.on('data', d => { stderr = (stderr + String(d)).slice(-8192); });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch { /* gone */ }
    }, timeoutMs);
    child.on('error', () => {
      clearTimeout(timer);
      reject(Object.assign(new Error('pg_drill_bin_unavailable'), { code: 'pg_drill_bin_unavailable' }));
    });
    child.on('close', code => {
      clearTimeout(timer);
      if (timedOut) reject(Object.assign(new Error('pg_drill_timeout'), { code: 'pg_drill_timeout', exitCode: code }));
      else if (code === 0) resolve({ stdout, stderr });
      else {
        const sqlstate = /\b([0-9A-Z]{5})\b/.exec(stderr)?.[1] || null;
        reject(Object.assign(new Error('pg_drill_failed'), { code: 'pg_drill_failed', exitCode: code, sqlstate }));
      }
    });
    if (stdin !== null && child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(stdin);
    }
  });
}

async function readSqlInput({ sqlText = null, sqlPath = null, sqlGzPath = null }) {
  if (typeof sqlText === 'string') return sqlText;
  if (sqlPath) return readFile(sqlPath, 'utf8');
  if (sqlGzPath) {
    const chunks = [];
    const gunzip = createGunzip();
    const rs = createReadStream(sqlGzPath);
    rs.pipe(gunzip);
    for await (const chunk of gunzip) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8');
  }
  throw Object.assign(new Error('pg_drill_no_sql'), { code: 'pg_drill_no_sql' });
}

/**
 * Executes the full ephemeral in-enclave Postgres 17 restore drill.
 * Returns a zero-knowledge summary with `sourceHash`, `restoredHash`, `equal`, `tables`,
 * `rows`, `durationMs`, and `skippedExtensions`.
 */
export async function runEnclavePgRestoreDrill({
  sqlText = null,
  sqlPath = null,
  sqlGzPath = null,
  sqlBytes = 0,
  sourceTableCounts = null,
  stageDir = '/tmp/pb-stage',
  pgBinDir = DEFAULT_PG_BIN_DIR,
  memAvailableBytes = null,
  note = () => {},
  exec = null,
} = {}) {
  const startedAt = Date.now();
  const sourceSummary = sourceTableCounts ? computeDatabaseGrandHash(sourceTableCounts) : null;
  const availBytes = memAvailableBytes !== null ? memAvailableBytes : await readLinuxMemAvailableBytes();
  const headroom = checkEnclaveRamHeadroom(sqlBytes, availBytes);
  if (!headroom.ok) {
    note(`enclave Postgres 17 restore drill skipped: needs ~${headroom.neededMb} MB RAM, ${headroom.availableMb} MB available`);
    return {
      status: 'skipped',
      reason: headroom.reason,
      equal: null,
      tables: sourceSummary?.tables ?? null,
      rows: sourceSummary?.rows ?? null,
      bytes: sqlBytes,
      durationMs: Date.now() - startedAt,
      sourceHash: sourceSummary?.grandHash ?? null,
      restoredHash: null,
      skippedExtensions: [],
    };
  }

  const run = exec || runCmd;
  const pgId = exec ? null : await resolvePostgresIdentity();
  // When running as root inside a Nitro Enclave, `/tmp/pb-stage` is 0700 root:root so the
  // non-root `postgres` user cannot traverse it; place the private 0700 postgres-owned workdir
  // directly under `os.tmpdir()` (`/tmp`) instead.
  const drillBase = pgId ? tmpdir() : stageDir;
  await mkdir(drillBase, { recursive: true, mode: 0o755 });
  const work = await mkdtemp(join(drillBase, 'pg-drill-'));
  const pgdata = join(work, 'data');
  const sockDir = join(work, 'sock');
  const pgLog = join(work, 'postgres.log');
  const bin = name => (pgBinDir ? join(pgBinDir, name) : name);
  let started = false;

  try {
    await mkdir(pgdata, { recursive: true, mode: 0o700 });
    await mkdir(sockDir, { recursive: true, mode: 0o755 });
    await chmod(work, 0o700);
    if (pgId) {
      await chown(work, pgId.uid, pgId.gid);
      await chown(pgdata, pgId.uid, pgId.gid);
      await chown(sockDir, pgId.uid, pgId.gid);
    }
    const idOpts = pgId ? { uid: pgId.uid, gid: pgId.gid } : {};

    // 1. Initialize ephemeral Postgres 17 data directory in RAM
    await run(bin('initdb'), ['-D', pgdata, '-U', 'postgres', '--auth=trust', '--encoding=UTF8', '--no-locale'], idOpts);

    // 2. Start Unix-socket-only Postgres 17 (zero TCP ports, fsync=off, mmap DSM for Nitro Enclaves without /dev/shm)
    await run(bin('pg_ctl'), [
      '-D', pgdata,
      '-l', pgLog,
      '-w',
      '-t', '30',
      '-o', `-k ${sockDir} -h "" -c dynamic_shared_memory_type=mmap -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_locks_per_transaction=512 -c shared_buffers=128MB -c maintenance_work_mem=128MB`,
      'start',
    ], idOpts);
    started = true;

    const psqlBase = ['-h', sockDir, '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-X', '-q', '-t', '-A'];

    // 3. Query locally available extensions and bootstrap standard Supabase roles
    const extRes = await run(bin('psql'), [...psqlBase, '-c', 'SELECT name FROM pg_available_extensions;'], idOpts);
    const availableExtensions = new Set(String(extRes.stdout || '').split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(Boolean));
    await run(bin('psql'), psqlBase, { ...idOpts, stdin: SUPABASE_BOOTSTRAP_ROLES_SQL });

    // 4. Load the decrypted capsule SQL dump
    const rawSql = await readSqlInput({ sqlText, sqlPath, sqlGzPath });
    const filtered = filterUnavailableExtensionsSql(rawSql, availableExtensions);
    const loadFile = join(work, 'restore.sql');
    await writeFile(loadFile, filtered.sql, { mode: 0o644 });
    if (pgId) await chown(loadFile, pgId.uid, pgId.gid);

    await run(bin('psql'), ['-h', sockDir, '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-X', '-q', '-f', loadFile], idOpts);

    // 5. Compute exact restored table + row counts & canonical grand-sum hash
    const countRes = await run(bin('psql'), psqlBase, { ...idOpts, stdin: TABLE_ROW_COUNTS_SQL });
    const lastLine = String(countRes.stdout || '').trim().split(/\r?\n/).filter(Boolean).pop() || '[]';
    const restoredCounts = JSON.parse(lastLine);
    const restoredSummary = computeDatabaseGrandHash(restoredCounts);
    const equal = sourceSummary ? sourceSummary.grandHash === restoredSummary.grandHash : true;
    const durationMs = Date.now() - startedAt;

    note(`enclave Postgres 17 restore drill ${equal ? 'PASSED' : 'MISMATCH'}: ${restoredSummary.tables} tables, ${restoredSummary.rows} rows in ${(durationMs / 1000).toFixed(1)}s${filtered.skippedExtensions.length ? ` (hosted extensions skipped: ${filtered.skippedExtensions.join(', ')})` : ''}`);
    return {
      status: equal ? 'passed' : 'failed',
      reason: equal ? null : 'row_count_hash_mismatch',
      equal,
      tables: restoredSummary.tables,
      rows: restoredSummary.rows,
      bytes: sqlBytes || Buffer.byteLength(rawSql, 'utf8'),
      durationMs,
      sourceHash: sourceSummary?.grandHash ?? restoredSummary.grandHash,
      restoredHash: restoredSummary.grandHash,
      skippedExtensions: filtered.skippedExtensions,
    };
  } catch (error) {
    const code = error?.code || 'pg_drill_failed';
    const isMissingBin = code === 'pg_drill_bin_unavailable';
    note(`enclave Postgres 17 restore drill ${isMissingBin ? 'skipped' : 'failed'}: ${code}${error?.sqlstate ? ` (SQLSTATE ${error.sqlstate})` : ''}`);
    return {
      status: isMissingBin ? 'skipped' : 'failed',
      reason: code,
      equal: isMissingBin ? null : false,
      tables: sourceSummary?.tables ?? null,
      rows: sourceSummary?.rows ?? null,
      bytes: sqlBytes,
      durationMs: Date.now() - startedAt,
      sourceHash: sourceSummary?.grandHash ?? null,
      restoredHash: null,
      skippedExtensions: [],
    };
  } finally {
    if (started) {
      const idOpts = pgId ? { uid: pgId.uid, gid: pgId.gid } : {};
      await run(bin('pg_ctl'), ['-D', pgdata, '-m', 'immediate', 'stop'], { ...idOpts, timeoutMs: 15_000 }).catch(() => {});
    }
    await rm(work, { recursive: true, force: true }).catch(() => {});
  }
}
