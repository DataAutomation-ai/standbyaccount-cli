import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  checkEnclaveRamHeadroom,
  filterUnavailableExtensionsSql,
  runEnclavePgRestoreDrill,
} from '../cloud/enclave-job/pg-restore-drill.mjs';
import { computeDatabaseGrandHash } from '../cloud/enclave-job/validation-receipt.mjs';

test('checkEnclaveRamHeadroom enforces 3.2x SQL + 1.5 GiB reserve to prevent OOM on m6a.xlarge (12 GiB enclave)', () => {
  const gib = 1024 ** 3;
  // 500 MB DB on 10 GiB available RAM -> OK
  assert.equal(checkEnclaveRamHeadroom(500 * 1024 * 1024, 10 * gib).ok, true);
  // 2.5 GB DB on 10 GiB available RAM -> OK (needs ~9.5 GiB)
  assert.equal(checkEnclaveRamHeadroom(2.5 * gib, 10 * gib).ok, true);
  // 4 GB DB on 10 GiB available RAM -> cleanly skipped (ram_limit_exceeded)
  const big = checkEnclaveRamHeadroom(4 * gib, 10 * gib);
  assert.equal(big.ok, false);
  assert.equal(big.reason, 'ram_limit_exceeded');
});

test('filterUnavailableExtensionsSql skips only unavailable hosted-only extensions and preserves all tables, rows, and available extensions', () => {
  const dump = [
    'CREATE EXTENSION IF NOT EXISTS "vector" WITH SCHEMA "extensions";',
    'CREATE EXTENSION IF NOT EXISTS "pg_net" WITH SCHEMA "extensions";',
    'COMMENT ON EXTENSION "pg_net" IS \'Async HTTP\';',
    'CREATE EXTENSION IF NOT EXISTS pg_graphql;',
    'CREATE TABLE public.orders (id bigint primary key);',
    'INSERT INTO public.orders VALUES (1);',
  ].join('\n');

  const filtered = filterUnavailableExtensionsSql(dump, new Set(['vector', 'postgis', 'pg_cron', 'plpgsql']));
  assert.deepEqual(filtered.skippedExtensions, ['pg_graphql', 'pg_net']);
  assert.match(filtered.sql, /CREATE EXTENSION IF NOT EXISTS "vector"/);
  assert.match(filtered.sql, /CREATE TABLE public\.orders/);
  assert.match(filtered.sql, /INSERT INTO public\.orders VALUES \(1\)/);
  assert.doesNotMatch(filtered.sql, /^CREATE EXTENSION.*"pg_net"/m);
  assert.doesNotMatch(filtered.sql, /^CREATE EXTENSION.*pg_graphql/m);
});

test('runEnclavePgRestoreDrill runs initdb -> pg_ctl start -> bootstrap roles -> psql load -> count match -> pg_ctl stop', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-pg-drill-test-'));
  const calls = [];
  try {
    const sourceCounts = [
      { schema: 'auth', table: 'users', rows: 12 },
      { schema: 'public', table: 'projects', rows: 5 },
    ];
    const mockExec = async (bin, args, opts = {}) => {
      const name = bin.split(/[/\\]/).pop();
      calls.push({ name, args });
      if (name === 'psql' && args.includes('SELECT name FROM pg_available_extensions;')) {
        return { stdout: 'plpgsql\nvector\npostgis\npg_cron\n', stderr: '' };
      }
      if (name === 'psql' && typeof opts.stdin === 'string' && opts.stdin.includes('_pb_drill_counts')) {
        return { stdout: `${JSON.stringify(sourceCounts)}\n`, stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const res = await runEnclavePgRestoreDrill({
      sqlText: 'CREATE EXTENSION IF NOT EXISTS "pg_net";\nCREATE TABLE public.projects (id int);\n',
      sqlBytes: 1024,
      sourceTableCounts: sourceCounts,
      stageDir: dir,
      memAvailableBytes: 8 * 1024 ** 3,
      exec: mockExec,
    });

    assert.equal(res.status, 'passed');
    assert.equal(res.equal, true);
    assert.equal(res.tables, 2);
    assert.equal(res.rows, 17);
    assert.equal(res.sourceHash, computeDatabaseGrandHash(sourceCounts).grandHash);
    assert.equal(res.restoredHash, res.sourceHash);
    assert.deepEqual(res.skippedExtensions, ['pg_net']);
    assert.ok(calls.some(c => c.name === 'initdb'));
    assert.ok(calls.some(c => c.name === 'pg_ctl' && c.args.includes('start')));
    assert.ok(calls.some(c => c.name === 'pg_ctl' && c.args.includes('stop')));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('runEnclavePgRestoreDrill fails loudly when restored row-count grand hash does not match source', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-pg-drill-mismatch-'));
  try {
    const mockExec = async (bin, args, opts = {}) => {
      const name = bin.split(/[/\\]/).pop();
      if (name === 'psql' && args.includes('SELECT name FROM pg_available_extensions;')) return { stdout: 'plpgsql\n', stderr: '' };
      if (name === 'psql' && typeof opts.stdin === 'string' && opts.stdin.includes('_pb_drill_counts')) {
        return { stdout: JSON.stringify([{ schema: 'public', table: 'orders', rows: 99 }]) + '\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };
    const res = await runEnclavePgRestoreDrill({
      sqlText: 'CREATE TABLE public.orders (id int);\n',
      sqlBytes: 512,
      sourceTableCounts: [{ schema: 'public', table: 'orders', rows: 100 }],
      stageDir: dir,
      memAvailableBytes: 8 * 1024 ** 3,
      exec: mockExec,
    });
    assert.equal(res.status, 'failed');
    assert.equal(res.equal, false);
    assert.equal(res.reason, 'row_count_hash_mismatch');
    assert.notEqual(res.sourceHash, res.restoredHash);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
