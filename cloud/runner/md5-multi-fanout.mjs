/**
 * Universal MD5-split parallel fan-out engine for Portabase Runner operations.
 *
 * Extends the content-agnostic MD5 hex-prefix partitioning in `./md5-fanout.mjs`
 * (4 / 8 / 16 disjoint hex lanes: `0-1`, `2-3`, ..., `e-f`) to any parallelizable
 * batch operation inside the confidential runner:
 *   - Encrypted capsule part uploads across multiple storage vaults simultaneously
 *     (Dropbox, Google Drive, OneDrive, Box, AWS S3, rclone)
 *   - Parallel Storage object downloads / uploads / SHA-256 verification
 *   - Parallel table verification / export shards
 *
 * Deterministic & blind: lane ownership is decided solely by `md5(key)[0]`,
 * so lanes never contend on shared items and never leak customer data.
 */
import {
  DEFAULT_COPIERS,
  DEFAULT_MAX_ATTEMPTS,
  copierForDigest,
  hexAssignment,
  md5Hex,
  parseCopierCount,
} from './md5-fanout.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/**
 * Partition items into 4, 8, or 16 disjoint lanes by the first hex digit of
 * `md5(keyOf(item))` (or `digestOf(item)` when an MD5 digest is already known).
 */
export function splitByMd5(items, { copiers = DEFAULT_COPIERS, keyOf = item => String(item), digestOf = null } = {}) {
  const n = parseCopierCount(copiers);
  const assignment = hexAssignment(n);
  const lanes = assignment.map((hexChars, lane) => ({ lane, hexChars, items: [] }));
  for (const item of items || []) {
    const digest = digestOf ? digestOf(item) : md5Hex(String(keyOf(item)));
    const idx = copierForDigest(digest, assignment);
    lanes[idx].items.push(item);
  }
  return { copiers: n, assignment, lanes };
}

/**
 * Execute `worker(item, { lane, attempt })` concurrently across 4 / 8 / 16 MD5-split lanes.
 * Supports bounded per-item retries and optional per-lane concurrency (`perLane`).
 */
export async function runMd5FanOut(
  items,
  {
    copiers = DEFAULT_COPIERS,
    keyOf = item => String(item),
    digestOf = null,
    worker,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    perLane = 1,
    stopOnError = true,
    onProgress = null,
  } = {}
) {
  if (typeof worker !== 'function') fail('worker_required');
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 10) fail('invalid_max_attempts');
  if (!Number.isSafeInteger(perLane) || perLane < 1 || perLane > 16) fail('invalid_per_lane');

  const { copiers: laneCount, lanes } = splitByMd5(items, { copiers, keyOf, digestOf });
  const total = (items || []).length;
  let completed = 0;
  let failedCount = 0;
  let aborted = false;
  let firstError = null;
  const results = [];
  const errors = [];

  const runItem = async (item, laneIndex) => {
    let lastErr = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      if (stopOnError && aborted) return { skipped: true };
      try {
        const value = await worker(item, { lane: laneIndex, attempt });
        completed++;
        if (onProgress) {
          try { onProgress({ completed, total, lane: laneIndex, attempt }); } catch { /* best effort */ }
        }
        return { ok: true, value, retries: attempt - 1 };
      } catch (err) {
        lastErr = err;
      }
    }
    failedCount++;
    if (!firstError) firstError = lastErr;
    if (stopOnError) aborted = true;
    errors.push({ lane: laneIndex, code: lastErr?.code || 'worker_failed', error: lastErr });
    return { ok: false, error: lastErr, retries: maxAttempts - 1 };
  };

  const laneStats = await Promise.all(lanes.map(async ({ lane, hexChars, items: laneItems }) => {
    let processed = 0;
    let retries = 0;
    let failed = 0;
    let cursor = 0;
    const runners = Array.from({ length: Math.min(perLane, Math.max(1, laneItems.length)) }, async () => {
      while (cursor < laneItems.length) {
        if (stopOnError && aborted) break;
        const item = laneItems[cursor++];
        const outcome = await runItem(item, lane);
        if (outcome.skipped) break;
        retries += outcome.retries || 0;
        if (outcome.ok) {
          processed++;
          results.push(outcome.value);
        } else {
          failed++;
        }
      }
    });
    await Promise.all(runners);
    return { lane, hexChars, assigned: laneItems.length, processed, retries, failed };
  }));

  if (stopOnError && firstError) throw firstError;

  return {
    ok: failedCount === 0,
    copiers: laneCount,
    total,
    completed,
    failed: failedCount,
    laneStats,
    results,
    errors,
  };
}

/**
 * Fan out encrypted capsule parts across ALL attached cloud storage vaults in parallel
 * (Dropbox, Google Drive, OneDrive, Box, AWS S3, rclone), using MD5-split lanes within
 * each destination for maximum parallel throughput.
 *
 * Honors `toleratePartialFailure`: when true, individual vault failures are recorded
 * cleanly instead of aborting sibling vaults or direct Supabase restoration.
 */
export async function fanOutVaultUploads({
  parts = [],
  destinations = [],
  copiers = DEFAULT_COPIERS,
  uploadPart,
  maxAttempts = DEFAULT_MAX_ATTEMPTS,
  toleratePartialFailure = false,
  onProgress = null,
} = {}) {
  if (typeof uploadPart !== 'function') fail('upload_part_required');
  if (!Array.isArray(destinations) || destinations.length === 0) fail('vault_destination_required');

  const settled = await Promise.all(destinations.map(async destination => {
    const provider = destination?.provider || 'unknown';
    try {
      const run = await runMd5FanOut(parts, {
        copiers,
        keyOf: part => part?.md5 || part?.name || String(part?.index ?? part),
        digestOf: part => (typeof part?.md5 === 'string' && /^[a-f0-9]{32}$/i.test(part.md5)
          ? part.md5.toLowerCase()
          : md5Hex(String(part?.name || part?.index || part))),
        maxAttempts,
        stopOnError: true,
        worker: (part, ctx) => uploadPart(destination, part, ctx),
        onProgress: onProgress ? p => onProgress({ provider, ...p }) : null,
      });
      return {
        provider,
        status: 'ok',
        partsUploaded: run.completed,
        copiers: run.copiers,
        laneStats: run.laneStats,
      };
    } catch (err) {
      return {
        provider,
        status: 'failed',
        code: err?.code || 'vault_upload_failed',
        partsUploaded: 0,
      };
    }
  }));

  const succeeded = settled.filter(d => d.status === 'ok');
  const failed = settled.filter(d => d.status === 'failed');
  const ok = failed.length === 0 || (toleratePartialFailure && (succeeded.length > 0 || destinations.length > 0));

  return {
    ok,
    allSucceeded: failed.length === 0,
    partialFallback: toleratePartialFailure && failed.length > 0,
    succeededCount: succeeded.length,
    failedCount: failed.length,
    destinations: settled,
  };
}
