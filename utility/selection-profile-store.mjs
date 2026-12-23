/**
 * Selection profile store: remembers the picker's exclusions as one encrypted
 * object in the CUSTOMER's own vault, at
 *   <vault root>/portabase/selection-profiles/<pairKey>.json.enc
 *
 * The object is sealed with the customer's run key (the capsule passphrase) and
 * bound to its source/destination pair. Only the runner, the enclave or the CLI
 * can open it; nothing is decrypted on a Portabase web server.
 *
 * Every method answers with a safe error code instead of throwing, and vault
 * details never leave this module. A profile that cannot be read is reported as
 * an error, never as "no profile", and is never overwritten.
 */
import { CAPSULE_PASSPHRASE_MIN_LENGTH, openJsonDocument, sealJsonDocument } from './capsule-crypto.mjs';
import { emptyProfile, normalizeProfile, pairKey, selectionProfileObjectPath } from './selection-profile.mjs';
import { readVaultObject, removeVaultObject, runTool, writeVaultObject } from './vault-store.mjs';

export const SELECTION_PROFILE_UNAVAILABLE = 'selection_profile_unavailable';
export const SELECTION_PROFILE_PASSPHRASE_MISSING = 'selection_profile_passphrase_missing';

/** A stalled vault must not hold up the picker or a job. */
const VAULT_REQUEST_TIMEOUT_MS = 30_000;

/**
 * @param {object} options
 * @param {object} options.config - engine config; its `provider` addresses the vault
 * @param {string} options.projectRef - the source Supabase project ref
 * @param {string} options.passphrase - the customer's run key (never logged)
 * @param {(bytes: number) => void} [options.onWrite] - told the size of each vault write
 * @param {Function} [options.fetchImpl]
 * @param {Function} [options.run] - CLI runner used for S3 and rclone
 */
export function createSelectionProfileStore({ config, projectRef, passphrase, onWrite = () => {},
  fetchImpl = globalThis.fetch, run = runTool } = {}) {
  const vault = {
    config,
    run,
    fetchImpl: (url, init = {}) => fetchImpl(url, { ...init, signal: AbortSignal.timeout(VAULT_REQUEST_TIMEOUT_MS) }),
  };
  // A shorter key would seal a profile the engine refuses to open.
  const hasRunKey = typeof passphrase === 'string' && passphrase.length >= CAPSULE_PASSPHRASE_MIN_LENGTH;
  const address = () => {
    const key = pairKey(projectRef, config?.provider);
    return { key, objectPath: selectionProfileObjectPath(key) };
  };

  const load = async () => {
    if (!hasRunKey) return { found: false, profile: emptyProfile(), error: SELECTION_PROFILE_PASSPHRASE_MISSING };
    try {
      const { key, objectPath } = address();
      const bytes = await readVaultObject({ ...vault, objectPath, strict: true });
      if (!bytes?.length) return { found: false, profile: emptyProfile(), error: null };
      // The pair key is the expected AAD: a profile sealed for another pair never opens here.
      const profile = normalizeProfile(await openJsonDocument(JSON.parse(bytes.toString('utf8')), passphrase, key));
      return { found: true, profile, error: null };
    } catch {
      return { found: false, profile: emptyProfile(), error: SELECTION_PROFILE_UNAVAILABLE };
    }
  };

  return {
    load,

    /**
     * Stores the profile, comparing against the vault first: an unchanged
     * selection writes nothing, so it costs the customer no egress.
     *
     * @returns {Promise<{written: boolean, error: string|null}>}
     */
    async save(profile) {
      try {
        const next = normalizeProfile(profile);
        const stored = await load();
        if (stored.error) return { written: false, error: stored.error };
        if (JSON.stringify(next) === JSON.stringify(stored.profile)) return { written: false, error: null };
        const { key, objectPath } = address();
        const bytes = Buffer.from(JSON.stringify(await sealJsonDocument(next, passphrase, key)), 'utf8');
        await writeVaultObject({ ...vault, objectPath, bytes });
        onWrite(bytes.length);
        return { written: true, error: null };
      } catch {
        return { written: false, error: SELECTION_PROFILE_UNAVAILABLE };
      }
    },

    /**
     * Deletes the profile. This needs no run key, so it is also the way out of a
     * profile that can no longer be opened.
     *
     * @returns {Promise<{removed: boolean, error: string|null}>}
     */
    async reset() {
      try {
        const { removed } = await removeVaultObject({ ...vault, objectPath: address().objectPath });
        return { removed, error: null };
      } catch {
        return { removed: false, error: SELECTION_PROFILE_UNAVAILABLE };
      }
    },
  };
}
