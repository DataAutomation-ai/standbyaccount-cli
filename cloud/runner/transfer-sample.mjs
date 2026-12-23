/**
 * Live data-volume progress for a running copy: numbers only, never names, paths or data.
 *
 * The copy engine keeps counters while it works (database bytes read from the source, storage bytes, files done).
 * This samples them every few seconds and hands the latest numbers to `emit`. A reading that did not change since the
 * last emit is skipped, so a quiet stretch sends nothing. The numbers only ever go up (a counter that restarts, as a
 * retried file can, never makes the bar move backwards). A throwing `emit` or `read` is ignored: progress is best effort
 * and must never stop or fail a copy.
 */
const isCount = value => Number.isSafeInteger(value) && value >= 0;

export const TRANSFER_SAMPLE_MS = 4000;

/** The fields of one sample; anything that is not a plain non-negative integer becomes 0 (or null for totals). */
export function cleanSample(raw) {
  const sample = {
    bytesDone: isCount(raw?.bytesDone) ? raw.bytesDone : 0,
    objectsDone: isCount(raw?.objectsDone) ? raw.objectsDone : 0,
    objectsTotal: isCount(raw?.objectsTotal) ? raw.objectsTotal : null,
  };
  if (typeof raw?.databaseDone === 'boolean') sample.databaseDone = raw.databaseDone;
  // Restore progress: how many bytes of the backup the destination has read so far, and the backup's size. Plain numbers.
  if (isCount(raw?.restoreDone)) sample.restoreDone = raw.restoreDone;
  if (isCount(raw?.restoreTotal)) sample.restoreTotal = raw.restoreTotal;
  // How many files are being written at once, and the last change to that (a 429 back-off or a raise). Small integers only.
  if (Number.isSafeInteger(raw?.parallelism) && raw.parallelism >= 1 && raw.parallelism <= 64) {
    sample.parallelism = raw.parallelism;
    sample.parallelismEvent = ['start', 'backoff', 'raise'].includes(raw.parallelismEvent) ? raw.parallelismEvent : 'start';
    sample.parallelismFrom = Number.isSafeInteger(raw.parallelismFrom) && raw.parallelismFrom >= 1 && raw.parallelismFrom <= 64 ? raw.parallelismFrom : sample.parallelism;
  }
  return sample;
}

/**
 * @param {object} options
 * @param {() => object} options.read   returns { bytesDone, objectsDone, objectsTotal } right now
 * @param {(sample: object) => void} options.emit   receives a cleaned, never-decreasing sample
 * @param {number} [options.intervalMs]
 * @param {{ setInterval: Function, clearInterval: Function }} [options.timers] injectable for tests
 * @returns {{ stop: (final?: boolean) => void, sampleNow: () => void }}
 */
/**
 * The capsule build's Storage step, through the same sampler as the direct copy: counts only (files done, files total, bytes read).
 * `onObject(done, total, bytes)` is the hook stageStorage calls after every file; `stop()` sends one last reading and ends the timer.
 * No databaseDone flag is sent: the page knows from the phase, and a sticky "database done" would wrongly carry into the direct copy
 * that follows on the capsule-then-destination routes (copy-flow mergeTransfer never un-finishes it).
 */
export function createCapsuleStorageSampler({ emit, intervalMs, timers } = {}) {
  const live = { done: 0, total: null, bytes: 0 };
  const sampler = createTransferSampler({ emit, intervalMs, timers,
    read: () => ({ bytesDone: live.bytes, objectsDone: live.done, objectsTotal: live.total }) });
  return {
    onObject(done, total, bytes) { live.done = done; live.total = total; if (Number.isSafeInteger(bytes)) live.bytes = bytes; },
    stop: sampler.stop,
  };
}

export function createTransferSampler({ read, emit, intervalMs = TRANSFER_SAMPLE_MS, timers = globalThis } = {}) {
  if (typeof read !== 'function' || typeof emit !== 'function') throw new TypeError('read and emit are required');
  let last = null, stopped = false;
  const sampleNow = () => {
    if (stopped) return;
    let next;
    try { next = cleanSample(read()); } catch { return; }
    if (last) {
      next.bytesDone = Math.max(last.bytesDone, next.bytesDone);
      next.objectsDone = Math.max(last.objectsDone, next.objectsDone);
      if (next.objectsTotal === null) next.objectsTotal = last.objectsTotal;
      if (next.restoreDone !== undefined) next.restoreDone = Math.max(last.restoreDone ?? 0, next.restoreDone);
      if (next.bytesDone === last.bytesDone && next.objectsDone === last.objectsDone && next.objectsTotal === last.objectsTotal
        && next.databaseDone === last.databaseDone && next.restoreDone === last.restoreDone && next.restoreTotal === last.restoreTotal && next.parallelism === last.parallelism && next.parallelismEvent === last.parallelismEvent && next.parallelismFrom === last.parallelismFrom) return;
    }
    last = next;
    try { emit({ ...next }); } catch { /* progress is best effort */ }
  };
  const timer = timers.setInterval(sampleNow, intervalMs);
  timer?.unref?.();
  return {
    sampleNow,
    /** One last reading (so the final numbers are not lost), then stop. */
    stop(final = true) {
      if (stopped) return;
      if (final) sampleNow();
      stopped = true;
      timers.clearInterval(timer);
    },
  };
}
