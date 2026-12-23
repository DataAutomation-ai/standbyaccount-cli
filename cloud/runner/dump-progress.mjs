/**
 * Counts-only progress for the out-only runner status events (db_dump percent, files n/N).
 * No names, paths or data ever pass through here.
 */

/** Percent spans of the dump steps, keyed by the capture helper's raw file names. */
export const DUMP_SPANS = { '.roles.raw.sql': [0, 2], '.schema.raw.sql': [2, 10], '.data.raw.sql': [10, 85] };
export const DUMP_PROGRESS_POLL_MS = 2000;

/** Data-dump percent from byte counts only: bytes written so far vs the database size estimate. */
export function dumpBytesPct(bytes, estimate) {
  const [from, to] = DUMP_SPANS['.data.raw.sql'];
  if (!Number.isSafeInteger(estimate) || estimate <= 0 || !Number.isFinite(bytes) || bytes < 0) return from;
  return from + Math.floor((to - from) * Math.min(1, bytes / estimate));
}

/**
 * Status progress hooks: onDumpProgress(pct) and onObject(n, N). Percents are monotonic and capped at
 * 99 until dumpDone(), then exactly one 100. Files progress is held (latest count only) until then, so
 * db_dump 100 always precedes any files event, also in streaming mode where storage runs alongside
 * the dump. A throwing hook is ignored.
 */
export function orderedProgress({ onDumpProgress, onObject } = {}) {
  const call = (fn, ...args) => { if (fn) try { fn(...args); } catch { /* progress is best effort */ } };
  let last = -1, done = false, held = null;
  return {
    dump(pct) {
      if (done || !Number.isFinite(pct)) return;
      const p = Math.max(0, Math.min(99, Math.floor(pct)));
      if (p > last) { last = p; call(onDumpProgress, p); }
    },
    dumpDone() {
      if (done) return;
      done = true; call(onDumpProgress, 100);
      if (held) { call(onObject, ...held); held = null; }
    },
    object(n, N) { if (done) call(onObject, n, N); else held = [n, N]; },
  };
}
