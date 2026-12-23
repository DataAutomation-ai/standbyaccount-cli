import { chmod, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { validatePrivateDirectory } from './private-config.mjs';

const PROJECT_REF = /^[a-z0-9]{20}$/;
const RUNNER_ID = /^[A-Za-z0-9_-]{1,128}$/;
const fail = code => { throw Object.assign(new Error(code), { code }); };

export async function openRunnerState({ directory, runnerId, projectRef }) {
  if (!RUNNER_ID.test(runnerId || '') || !PROJECT_REF.test(projectRef || '')) fail('invalid_runner_state');
  const root = await validatePrivateDirectory(directory);
  await mkdir(root, { recursive: true, mode: 0o700 });
  const path = join(root, 'runner-state.sqlite');
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS runner_binding (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      runner_id TEXT NOT NULL,
      project_ref TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS inventory_snapshots (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      table_count INTEGER NOT NULL,
      table_bytes INTEGER NOT NULL,
      estimated_rows INTEGER NOT NULL,
      bucket_count INTEGER NOT NULL,
      object_count INTEGER NOT NULL,
      object_bytes INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS inventory_tables (
      snapshot_id TEXT NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
      table_key TEXT NOT NULL,
      schema_name TEXT NOT NULL,
      table_name TEXT NOT NULL,
      estimated_rows INTEGER NOT NULL,
      total_bytes INTEGER NOT NULL,
      selectable INTEGER NOT NULL CHECK (selectable IN (0, 1)),
      PRIMARY KEY (snapshot_id, table_key)
    );
    CREATE TABLE IF NOT EXISTS inventory_buckets (
      snapshot_id TEXT NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
      bucket_key TEXT NOT NULL,
      object_count INTEGER NOT NULL,
      total_bytes INTEGER NOT NULL,
      PRIMARY KEY (snapshot_id, bucket_key)
    );
    CREATE TABLE IF NOT EXISTS selection_revisions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL,
      inventory_id TEXT NOT NULL,
      config_ref TEXT NOT NULL,
      table_count INTEGER NOT NULL,
      bucket_count INTEGER NOT NULL,
      selected_bytes INTEGER NOT NULL,
      incremental_binary INTEGER NOT NULL CHECK (incremental_binary IN (0, 1))
    );
    CREATE TABLE IF NOT EXISTS selection_defaults (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      updated_at TEXT NOT NULL,
      selected_tables_json TEXT NOT NULL,
      selected_buckets_json TEXT NOT NULL,
      incremental_binary INTEGER NOT NULL CHECK (incremental_binary IN (0, 1))
    );
    CREATE TABLE IF NOT EXISTS runner_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      occurred_at TEXT NOT NULL,
      event_type TEXT NOT NULL,
      state TEXT NOT NULL,
      detail_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS selection_profile_egress (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      pending_bytes INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS selection_profile_claims (
      config_ref TEXT NOT NULL,
      config_revision INTEGER NOT NULL,
      job_id TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      PRIMARY KEY (config_ref, config_revision)
    );
  `);
  // Table exclusions: defaults are an EXCLUSION list so tables that appear later are included.
  // Older runners stored an include list in selected_*_json; selectionDefaults() converts it.
  const defaultColumns = new Set(db.prepare('PRAGMA table_info(selection_defaults)').all().map(row => row.name));
  if (!defaultColumns.has('excluded_tables_json')) db.exec('ALTER TABLE selection_defaults ADD COLUMN excluded_tables_json TEXT');
  if (!defaultColumns.has('excluded_buckets_json')) db.exec('ALTER TABLE selection_defaults ADD COLUMN excluded_buckets_json TEXT');
  // "Skip unchanged files" defaults to ON, including for rows saved before the option existed.
  const skipColumn = 'skip_unchanged_files INTEGER NOT NULL DEFAULT 1 CHECK (skip_unchanged_files IN (0, 1))';
  if (!defaultColumns.has('skip_unchanged_files')) db.exec(`ALTER TABLE selection_defaults ADD COLUMN ${skipColumn}`);
  if (!db.prepare('PRAGMA table_info(selection_revisions)').all().some(row => row.name === 'skip_unchanged_files')) {
    db.exec(`ALTER TABLE selection_revisions ADD COLUMN ${skipColumn}`);
  }
  await chmod(path, 0o600);
  const binding = db.prepare('SELECT runner_id, project_ref FROM runner_binding WHERE singleton = 1').get();
  if (binding && (binding.runner_id !== runnerId || binding.project_ref !== projectRef)) {
    db.close(); fail('runner_state_binding_mismatch');
  }
  if (!binding) db.prepare('INSERT INTO runner_binding(singleton, runner_id, project_ref, created_at) VALUES(1, ?, ?, ?)')
    .run(runnerId, projectRef, new Date().toISOString());

  const recordEvent = (eventType, state, detail = {}) => {
    const json = JSON.stringify(detail);
    if (json.length > 16 * 1024) fail('runner_state_event_too_large');
    db.prepare('INSERT INTO runner_events(occurred_at, event_type, state, detail_json) VALUES(?, ?, ?, ?)')
      .run(new Date().toISOString(), eventType, state, json);
    db.prepare('DELETE FROM runner_events WHERE id NOT IN (SELECT id FROM runner_events ORDER BY id DESC LIMIT 500)').run();
  };

  return {
    path,
    persistInventory(inventory) {
      const id = inventory.inventoryRevision, createdAt = inventory.generatedAt || new Date().toISOString();
      const tableBytes = inventory.tables.reduce((sum, row) => sum + row.bytes, 0);
      const estimatedRows = inventory.tables.reduce((sum, row) => sum + row.rows, 0);
      const objectBytes = inventory.buckets.reduce((sum, row) => sum + row.bytes, 0);
      const objectCount = inventory.buckets.reduce((sum, row) => sum + row.objectCount, 0);
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare(`INSERT INTO inventory_snapshots(id, created_at, table_count, table_bytes, estimated_rows, bucket_count, object_count, object_bytes)
          VALUES(?, ?, ?, ?, ?, ?, ?, ?)`).run(id, createdAt, inventory.tables.length, tableBytes, estimatedRows,
          inventory.buckets.length, objectCount, objectBytes);
        const tableStatement = db.prepare(`INSERT INTO inventory_tables(snapshot_id, table_key, schema_name, table_name, estimated_rows, total_bytes, selectable)
          VALUES(?, ?, ?, ?, ?, ?, ?)`);
        for (const row of inventory.tables) tableStatement.run(id, row.key, row.schema, row.name, row.rows, row.bytes, row.selectable ? 1 : 0);
        const bucketStatement = db.prepare(`INSERT INTO inventory_buckets(snapshot_id, bucket_key, object_count, total_bytes)
          VALUES(?, ?, ?, ?)`);
        for (const row of inventory.buckets) bucketStatement.run(id, row.key, row.objectCount, row.bytes);
        db.prepare('DELETE FROM inventory_snapshots WHERE id NOT IN (SELECT id FROM inventory_snapshots ORDER BY created_at DESC LIMIT 20)').run();
        db.exec('COMMIT');
      } catch (error) { db.exec('ROLLBACK'); throw error; }
      recordEvent('source.probed', 'complete', { tableCount: inventory.tables.length, tableBytes, estimatedRows,
        bucketCount: inventory.buckets.length, objectCount, objectBytes });
    },
    persistSelection({ inventoryId, configRef, tableCount, bucketCount, selectedBytes, incrementalBinary, skipUnchangedFiles = true }) {
      db.prepare(`INSERT INTO selection_revisions(created_at, inventory_id, config_ref, table_count, bucket_count, selected_bytes, incremental_binary, skip_unchanged_files)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?)`).run(new Date().toISOString(), inventoryId, configRef, tableCount, bucketCount,
        selectedBytes, incrementalBinary ? 1 : 0, skipUnchangedFiles ? 1 : 0);
      recordEvent('selection.saved', 'ready', { tableCount, bucketCount, selectedBytes, incrementalBinary, skipUnchangedFiles });
    },
    persistSelectionDefaults({ excludeTables, excludeBuckets, incrementalBinary, skipUnchangedFiles = true }) {
      const updatedAt = new Date().toISOString();
      db.prepare(`INSERT INTO selection_defaults(singleton, updated_at, selected_tables_json, selected_buckets_json,
          excluded_tables_json, excluded_buckets_json, incremental_binary, skip_unchanged_files)
        VALUES(1, ?, '[]', '[]', ?, ?, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET updated_at = excluded.updated_at,
          selected_tables_json = '[]', selected_buckets_json = '[]',
          excluded_tables_json = excluded.excluded_tables_json,
          excluded_buckets_json = excluded.excluded_buckets_json,
          incremental_binary = excluded.incremental_binary,
          skip_unchanged_files = excluded.skip_unchanged_files`)
        .run(updatedAt, JSON.stringify(excludeTables), JSON.stringify(excludeBuckets), incrementalBinary ? 1 : 0, skipUnchangedFiles ? 1 : 0);
      return { updatedAt };
    },
    selectionDefaults() {
      const row = db.prepare(`SELECT updated_at AS updatedAt, selected_tables_json AS selectedTables,
        selected_buckets_json AS selectedBuckets, excluded_tables_json AS excludeTables,
        excluded_buckets_json AS excludeBuckets, incremental_binary AS incrementalBinary,
        skip_unchanged_files AS skipUnchangedFiles
        FROM selection_defaults WHERE singleton = 1`).get();
      if (!row) return null;
      const incrementalBinary = Boolean(row.incrementalBinary);
      const skipUnchangedFiles = Boolean(row.skipUnchangedFiles);
      if (row.excludeTables !== null && row.excludeBuckets !== null) {
        return { updatedAt: row.updatedAt, excludeTables: JSON.parse(row.excludeTables),
          excludeBuckets: JSON.parse(row.excludeBuckets), incrementalBinary, skipUnchangedFiles };
      }
      // Legacy include list: exclude only what the customer had unticked in the inventory they were
      // looking at when they saved. Anything newer than that inventory is included by default.
      const selectedTables = new Set(JSON.parse(row.selectedTables));
      const selectedBuckets = new Set(JSON.parse(row.selectedBuckets));
      const snapshot = db.prepare('SELECT id FROM inventory_snapshots WHERE created_at <= ? ORDER BY created_at DESC LIMIT 1')
        .get(row.updatedAt);
      const excludeTables = snapshot ? db.prepare('SELECT table_key AS key FROM inventory_tables WHERE snapshot_id = ? AND selectable = 1 ORDER BY table_key')
        .all(snapshot.id).map(item => item.key).filter(key => !selectedTables.has(key)) : [];
      const excludeBuckets = snapshot ? db.prepare('SELECT bucket_key AS key FROM inventory_buckets WHERE snapshot_id = ? ORDER BY bucket_key')
        .all(snapshot.id).map(item => item.key).filter(key => !selectedBuckets.has(key)) : [];
      return { updatedAt: row.updatedAt, excludeTables, excludeBuckets, incrementalBinary, skipUnchangedFiles, migratedFromIncludeList: true };
    },
    recordEvent,
    /** Selection profile bytes written to the customer's vault and not yet carried by a revision. */
    addSelectionProfileEgress(bytes) {
      db.prepare(`INSERT INTO selection_profile_egress(singleton, pending_bytes) VALUES(1, ?)
        ON CONFLICT(singleton) DO UPDATE SET pending_bytes = pending_bytes + excluded.pending_bytes`).run(bytes);
    },
    pendingSelectionProfileEgress() {
      return db.prepare('SELECT pending_bytes AS bytes FROM selection_profile_egress WHERE singleton = 1').get()?.bytes ?? 0;
    },
    /** The revision that carries `bytes` exists: they now travel with that revision. */
    settleSelectionProfileEgress(bytes) {
      db.prepare('UPDATE selection_profile_egress SET pending_bytes = MAX(0, pending_bytes - ?) WHERE singleton = 1').run(bytes);
    },
    /**
     * One-shot claim of the profile bytes a config revision carries. They are
     * billed with the first job on that revision, so a retry, re-run or
     * duplicated queue request never bills them again.
     *
     * @returns {boolean} true when this call owns the billing
     */
    claimSelectionProfileEgress({ configRef, configRevision, jobId } = {}) {
      if (typeof configRef !== 'string' || !configRef || !Number.isSafeInteger(configRevision) || configRevision < 1) return false;
      const result = db.prepare(`INSERT OR IGNORE INTO selection_profile_claims(config_ref, config_revision, job_id, claimed_at)
        VALUES(?, ?, ?, ?)`).run(configRef, configRevision, String(jobId || ''), new Date().toISOString());
      db.prepare('DELETE FROM selection_profile_claims WHERE rowid NOT IN (SELECT rowid FROM selection_profile_claims ORDER BY rowid DESC LIMIT 500)').run();
      return Number(result.changes) > 0;
    },
    summary() {
      const latest = db.prepare('SELECT * FROM inventory_snapshots ORDER BY created_at DESC LIMIT 1').get() || null;
      const selections = db.prepare('SELECT COUNT(*) AS count FROM selection_revisions').get().count;
      const events = db.prepare('SELECT occurred_at AS occurredAt, event_type AS eventType, state, detail_json AS detail FROM runner_events ORDER BY id DESC LIMIT 12').all()
        .map(row => ({ ...row, detail: JSON.parse(row.detail) }));
      return { persistent: true, latestInventory: latest, selectionCount: selections, events };
    },
    close() { db.close(); },
  };
}
