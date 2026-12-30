/**
 * What a sealed copier may say about where it stopped, and which database mode it ran (owner, 2026-11-23: "more robust
 * logging", and "the switches never revealed anything").
 *
 * The production image sends no container output anywhere (tee.launch_policy.log_redirect=never), so the finish report is
 * the only thing that leaves. Everything here is a fixed word or a small number: a stage from the list below, a step word,
 * which side, an HTTP status, an exit status. Never a name, a URL, a key, a message or a row.
 *
 * No imports: the control plane's status endpoint reads these too (same as signin-preflight.mjs).
 */

/** Where a run can stop, in the order a sealed copy goes through them. */
export const FAILURE_STAGES = Object.freeze([
  'boot',              // Google's statement, the job's own secret
  'schedule_bundle',   // a scheduled copy: opening the customer's saved, sealed sign-ins
  'handoff',           // waiting for the customer's sealed package
  'package',           // the sealed package was opened and is being read
  'selfhost',          // creating the customer's own server and installing Supabase on it
  'signin',            // Supabase sign-ins / access tokens, the early test of every read
  'destination_check', // is the destination empty, or an earlier PortaBase copy of this source
  'access_check',      // Edge Functions and secret names readable on both projects
  'your_answer',       // the table list / checklist sent to the customer, waiting for the answer
  'source_list',       // the source's tables and buckets, to apply the customer's rules
  'tool_check',        // the copy tool accepts the sign-in; the secret-values helper may be deployed
  'extensions_enable', // the extensions the preflight listed are turned on in the destination (Auto-Enable)
  'capsule',           // the storage capsule: built, checked, uploaded, read back
  'webhooks',          // Database Webhooks switched on in the destination
  'copy',              // the database and files
  'functions',         // Edge Functions and secrets
  'ping',              // daily scheduled keep-alive ping
]);

const STEP_RE = /^[a-z_]{1,32}$/;
const WORD_RE = /^[a-z0-9_]{1,64}$/;

/**
 * The failure report as it goes in the finish event and as the status endpoint gives it back: only the fields that
 * pass their fixed shape. null when there is no stage to report.
 */
export function publicFailure(value) {
  if (!value || typeof value !== 'object' || !FAILURE_STAGES.includes(value.stage)) return null;
  return {
    stage: value.stage,
    ...(typeof value.step === 'string' && STEP_RE.test(value.step) ? { step: value.step } : {}),
    ...(value.side === 'source' || value.side === 'target' ? { side: value.side } : {}),
    ...(Number.isInteger(value.status) && value.status >= 100 && value.status <= 599 ? { status: value.status } : {}),
    ...(Number.isInteger(value.exitCode) && value.exitCode >= 0 && value.exitCode <= 255 ? { exitCode: value.exitCode } : {}),
    ...(typeof value.cause === 'string' && WORD_RE.test(value.cause) ? { cause: value.cause } : {}),
  };
}

/** The report for an error caught at `stage`: the stage plus whatever fixed details the error carries. */
export function failureOf(stage, error) {
  const fromCode = /^management_http_([0-9]{3})$/.exec(typeof error?.code === 'string' ? error.code : '');
  return publicFailure({
    stage,
    step: error?.step,
    side: error?.side,
    status: Number.isInteger(error?.status) ? error.status : fromCode ? Number(fromCode[1]) : undefined,
    exitCode: error?.exitCode,
    cause: error?.cause,
  });
}

/** Database modes a sealed copy can run. 'data-only' is refused before anything is written (see parseSealedCopy). */
export const RUN_DUMP_MODES = Object.freeze(['full', 'schema-only']);

/**
 * Which database mode ran and how many tables had their rows left out, as the copier reports them:
 * { dumpMode: 'full' | 'schema-only', rowsSkippedTables: n }. null when the copier did not say (an older image).
 */
export function publicRunMode(value) {
  if (!value || typeof value !== 'object' || !RUN_DUMP_MODES.includes(value.dumpMode)) return null;
  const n = value.rowsSkippedTables;
  return { dumpMode: value.dumpMode, rowsSkippedTables: Number.isSafeInteger(n) && n >= 0 && n <= 100000 ? n : 0 };
}

/** One run-log line saying which mode runs; counts only, never a table name. */
export function runModeLine(mode) {
  const skipped = mode.rowsSkippedTables
    ? `; rows left out for ${mode.rowsSkippedTables} table${mode.rowsSkippedTables === 1 ? '' : 's'} (pg_dump --exclude-table-data), their definitions are kept`
    : '';
  return mode.dumpMode === 'schema-only'
    ? `database mode: schema only (pg_dump --schema-only): table definitions, policies, triggers and functions, no table rows${skipped}`
    : `database mode: full (definitions and rows)${skipped}`;
}
