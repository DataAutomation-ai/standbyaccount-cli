/**
 * Native Supabase Vault secret transfer inside the sealed enclave (owner 2026-11-30).
 *
 * A plain pg_dump copies raw encrypted rows from `vault.secrets`, which are encrypted with
 * the SOURCE project's pgsodium root key and cannot be decrypted on Destination.
 * Inside the Google Confidential Space runner, we read `vault.decrypted_secrets` on Source
 * and re-create each secret natively on Destination via `vault.create_secret($1, $2, $3)`
 * so Destination encrypts them with its own pgsodium root key.
 *
 * Zero secret names or values are ever logged or returned — only integer counts.
 */
import pg from 'pg';
import { pgConfig, supabaseCaFromEnv } from '../../netlify/shared/copy-db.mjs';

const READ_VAULT_SQL = `
  SELECT name, description, decrypted_secret
  FROM vault.decrypted_secrets
  WHERE decrypted_secret IS NOT NULL
  ORDER BY created_at ASC NULLS LAST, name ASC NULLS LAST
`;

const IGNORABLE_PG_CODES = new Set(['42P01', '3F000', '42501', '42883']);

async function defaultWithClient(dbUrl, fn) {
  const ca = supabaseCaFromEnv();
  const client = new pg.Client({ ...pgConfig(dbUrl, ca), query_timeout: 15_000, statement_timeout: 15_000 });
  await client.connect();
  try {
    return await fn(client);
  } finally {
    await client.end().catch(() => {});
  }
}

/**
 * Read all readable Supabase Vault secrets from a database.
 * Returns `{ ok, available, rows }` (caller must keep `rows` encrypted / in memory only).
 */
export async function readVaultSecrets({ dbUrl, withClient = defaultWithClient }) {
  if (!dbUrl) return { ok: true, available: false, rows: [] };
  try {
    const rows = await withClient(dbUrl, async client => {
      const res = await client.query(READ_VAULT_SQL);
      return Array.isArray(res?.rows) ? res.rows : [];
    });
    return { ok: true, available: true, rows };
  } catch (err) {
    if (IGNORABLE_PG_CODES.has(err?.code)) return { ok: true, available: false, rows: [] };
    return { ok: false, available: false, rows: [], error: String(err?.code || 'vault_read_failed') };
  }
}

/**
 * Recreate Supabase Vault secrets natively on a destination database inside a single transaction.
 * Returns `{ ok, available, total, copied, skipped }` (counts only, never secret values).
 */
export async function restoreVaultSecrets({ targetDbUrl, rows, withClient = defaultWithClient }) {
  if (!targetDbUrl) return { ok: true, available: false, total: 0, copied: 0, skipped: 0 };
  const list = Array.isArray(rows) ? rows : [];
  if (!list.length) return { ok: true, available: true, total: 0, copied: 0, skipped: 0 };
  try {
    const counts = await withClient(targetDbUrl, async client => {
      await client.query('BEGIN');
      try {
        // Remove foreign-encrypted rows dumped from source so destination creates clean native rows.
        await client.query('DELETE FROM vault.secrets');
        let copied = 0;
        let skipped = 0;
        for (const r of list) {
          if (typeof r?.decrypted_secret !== 'string') { skipped++; continue; }
          await client.query('SELECT vault.create_secret($1, $2, $3)', [
            r.decrypted_secret,
            typeof r.name === 'string' && r.name.length ? r.name : null,
            typeof r.description === 'string' ? r.description : '',
          ]);
          copied++;
        }
        await client.query('COMMIT');
        return { copied, skipped };
      } catch (inner) {
        await client.query('ROLLBACK').catch(() => {});
        throw inner;
      }
    });
    return { ok: true, available: true, total: list.length, copied: counts.copied, skipped: counts.skipped };
  } catch (err) {
    if (IGNORABLE_PG_CODES.has(err?.code)) return { ok: true, available: false, total: list.length, copied: 0, skipped: list.length };
    return { ok: false, available: true, total: list.length, copied: 0, skipped: list.length, error: String(err?.code || 'vault_write_failed') };
  }
}

/**
 * Copy all readable Supabase Vault secrets from Source to Destination inside a single transaction.
 * Returns `{ ok, available, total, copied, skipped }` (counts only, never secret values).
 */
export async function copyVaultSecrets({ sourceDbUrl, targetDbUrl, withClient = defaultWithClient }) {
  if (!sourceDbUrl || !targetDbUrl) return { ok: true, available: false, total: 0, copied: 0, skipped: 0 };
  const read = await readVaultSecrets({ dbUrl: sourceDbUrl, withClient });
  if (!read.ok || !read.available) return { ok: read.ok, available: read.available, total: 0, copied: 0, skipped: 0, ...(read.error ? { error: read.error } : {}) };
  if (!read.rows.length) return { ok: true, available: true, total: 0, copied: 0, skipped: 0 };
  return restoreVaultSecrets({ targetDbUrl, rows: read.rows, withClient });
}
