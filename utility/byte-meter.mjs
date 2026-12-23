import { Transform } from 'node:stream';

/**
 * Byte meter for one capture run.
 *
 * It counts the bytes that moved out of the source: the pg_dump stdout and
 * the storage object bodies. It never inspects, buffers or retains content —
 * only counters cross this boundary. The capsule upload to the vault is not
 * counted on top: it is a compressed and encrypted copy of the same bytes.
 */

const DEFAULT_MIN_INTERVAL_MS = 2000;
const DEFAULT_MIN_BYTES = 64 * 1e6;

const isByteCount = value => Number.isSafeInteger(value) && value >= 0;

/**
 * @param {object} [options]
 * @param {(event: object) => void} [options.onProgress] receives { phase, bytesDone, bytesTotal, objectsDone, objectsTotal }
 * @param {number} [options.minIntervalMs] minimum gap between two progress events
 * @param {number} [options.minBytes] minimum byte delta between two progress events
 * @param {() => number} [options.clock] injectable clock for the throttle
 */
export function createByteMeter({
  onProgress = null,
  minIntervalMs = DEFAULT_MIN_INTERVAL_MS,
  minBytes = DEFAULT_MIN_BYTES,
  clock = Date.now,
} = {}) {
  let total = 0;
  let phase = null;
  let bytesTotal = null;
  let objectsDone = 0;
  let objectsTotal = null;
  let lastEmitAt = clock();
  let lastEmitBytes = 0;
  const byPhase = new Map();

  const emit = () => {
    lastEmitAt = clock();
    lastEmitBytes = total;
    if (typeof onProgress !== 'function') return;
    try {
      onProgress({ phase, bytesDone: total, bytesTotal, objectsDone, objectsTotal });
    } catch { /* progress must never break a capture */ }
  };

  const maybeEmit = () => {
    if (typeof onProgress !== 'function') return;
    const now = clock();
    if (now - lastEmitAt >= minIntervalMs || total - lastEmitBytes >= minBytes) emit();
  };

  const add = bytes => {
    total += bytes;
    if (phase) byPhase.set(phase, (byPhase.get(phase) || 0) + bytes);
  };

  const meter = {
    /** Bytes counted so far. Exact while the total stays below 2^53. */
    get total() { return total; },

    /** Set the current phase and publish it immediately. */
    phase(name) {
      phase = typeof name === 'string' && name.length ? name : null;
      emit();
      return phase;
    },

    /** Add `bytes` to the total. */
    record(bytes) {
      if (!isByteCount(bytes)) throw new TypeError('byte count must be a non-negative safe integer');
      add(bytes);
      maybeEmit();
      return total;
    },

    /** A fresh pass-through counter. One Transform per stream: it cannot be re-piped. */
    counter() {
      return new Transform({
        transform(chunk, encoding, callback) {
          meter.record(chunk.length);
          callback(null, chunk);
        },
      });
    },

    /**
     * A child accumulator. Bytes are held until `commit()`, so a dump that
     * fails and is retried is never billed twice.
     */
    scope() {
      let held = 0;
      return {
        record(bytes) {
          if (!isByteCount(bytes)) throw new TypeError('byte count must be a non-negative safe integer');
          held += bytes;
          return held;
        },
        commit() {
          const moved = held;
          held = 0;
          if (moved) {
            add(moved);
            maybeEmit();
          }
          return moved;
        },
        discard() {
          const dropped = held;
          held = 0;
          return dropped;
        },
      };
    },

    /** Object counters for the storage phase. */
    objects(done, count) {
      if (isByteCount(done)) objectsDone = done;
      if (isByteCount(count)) objectsTotal = count;
      maybeEmit();
    },

    /** Pre-flight estimate, or null when it is unknown. */
    setTotal(value) {
      bytesTotal = isByteCount(value) ? value : null;
      return bytesTotal;
    },

    /** Publish the current counters now. */
    flush() { emit(); },

    /** Per-phase subtotals for the private status file. */
    snapshot() {
      return { total, db: byPhase.get('db') || 0, storage: byPhase.get('storage') || 0 };
    },
  };
  return meter;
}

/**
 * Count the selection profile bytes the runner already wrote to the customer's
 * vault, so they come out of the same transfer allowance as the capsule. The
 * worker only sets this variable on the one job that owns those bytes.
 *
 * @returns {number} the bytes counted
 */
export function recordProfileEgress(meter, env = process.env) {
  const bytes = Number(env.PORTABASE_PROFILE_EGRESS_BYTES || 0);
  if (!Number.isSafeInteger(bytes) || bytes <= 0) return 0;
  meter.record(bytes);
  return bytes;
}

/**
 * Progress sink for a child process: `proc.send({ type: 'portabase.transfer', ... })`.
 * A no-op when the channel is missing or closed, and never throws.
 */
export function ipcProgressSink(proc = process) {
  return event => {
    if (!proc || typeof proc.send !== 'function' || proc.connected === false) return;
    try {
      proc.send({ type: 'portabase.transfer', ...event }, () => {});
    } catch { /* the parent may already be gone */ }
  };
}
