/**
 * Selection profile: the remembered state of the object picker.
 *
 * Pure logic, no I/O. A profile stores EXCLUSIONS, so a table or bucket that
 * appears after the profile was written is included by default. It holds object
 * names only: never rows, tokens or credentials.
 *
 * The lists use the CLI's own format, `--exclude-table-data` (schema.table) and
 * `--exclude-buckets` (bucket id), and pass the same validators.
 */
import { createHash } from 'node:crypto';
import { validateExcludeBuckets, validateExcludeTableData } from './portabase-core.mjs';

export const SELECTION_PROFILE_VERSION = 1;

/** Folder inside the customer's vault that holds the encrypted profiles. */
export const SELECTION_PROFILE_DIR = 'portabase/selection-profiles';

const uniqueSorted = entries => [...new Set(entries)].sort();

/** An empty profile: nothing excluded, so everything is included. */
export function emptyProfile() {
  return { version: SELECTION_PROFILE_VERSION, excludeTables: [], excludeBuckets: [] };
}

/**
 * Validates and canonicalises a profile. Throws on an unknown version or on an
 * entry the CLI would reject, so a profile can never smuggle anything into an argv.
 */
export function normalizeProfile(profile) {
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) throw new Error('A selection profile must be an object.');
  const version = profile.version ?? SELECTION_PROFILE_VERSION;
  if (version !== SELECTION_PROFILE_VERSION) throw new Error(`Unsupported selection profile version: ${version}.`);
  return {
    version,
    excludeTables: uniqueSorted(validateExcludeTableData(profile.excludeTables)),
    excludeBuckets: uniqueSorted(validateExcludeBuckets(profile.excludeBuckets)),
  };
}

/**
 * Stable key for one source/destination pair. It is a one-way digest of an
 * allowlist of non-secret address fields, so a token on the provider can never
 * reach an object name.
 */
export function pairKey(projectRef, provider = {}) {
  if (typeof projectRef !== 'string' || !projectRef) throw new Error('A selection profile pair key needs a source project ref.');
  const type = provider.type === 'gdrive' ? 'google-drive' : provider.type;
  if (!type) throw new Error('A selection profile pair key needs a destination.');
  const address = [provider.bucket, provider.prefix, provider.folderPath || provider.folderName || provider.path, provider.remote]
    .map(value => String(value ?? '').replace(/^\/+|\/+$/g, ''));
  return createHash('sha256').update(['portabase-selection-profile-v1', projectRef, type, ...address].join('\0'), 'utf8').digest('hex');
}

/** Path of the encrypted profile inside the customer's vault. */
export function selectionProfileObjectPath(key) {
  return `${SELECTION_PROFILE_DIR}/${key}.json.enc`;
}
