/**
 * Streaming mode for the fan-out copy (behind --streaming).
 *
 * SQL dump: the single backup file is produced as a stream, compressed
 * (zstd, low level; or none) while it is written, cut into fixed-size chunks
 * as bytes arrive, each chunk md5'd and sent by the copier its md5 picks.
 * The receiver checks each chunk as it lands (asking again only for a
 * mismatched one), feeds verified chunks IN ORDER straight into the
 * decompressor, and the decompressor writes the single backup.sql that
 * the clean planner and the single-file restore read. No compressed archive
 * is ever rebuilt on disk.
 *
 * Storage: no tar, no compression, no splitting. Each object goes whole
 * from source to destination, fanned out over the copier groups by
 * md5(bucket/name), then is verified per object (download md5 vs the
 * destination's md5 eTag, or a destination re-read when there is none).
 * Only mismatches are recopied. Without `sync`, destination extras are counted, never deleted. With `sync` (the
 * destination is being replaced), unchanged files are skipped and files the source no longer has are deleted.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { finished } from 'node:stream/promises';
import zlib from 'node:zlib';
import { copierForDigest, DEFAULT_MAX_ATTEMPTS, fanOut, hexAssignment, md5Hex } from './md5-fanout.mjs';
import { compareStorage, deleteGone, listIncludedObjects, objectPath, planStorageSync, preflightStorage, runLanes, withRetry, createAdaptiveLimiter, runAdaptive } from './fanout-storage.mjs';
import { childBaseEnv } from './child-env.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };
export const DUMP_COMPRESS = Object.freeze(['zstd', 'none']);
/** Streaming dump codec when no option/env names one. */
export const DEFAULT_DUMP_COMPRESS = 'zstd';
export const DEFAULT_ZSTD_LEVEL = 3;

/** Prefer the zstd CLI; fall back to Node's zlib zstd; null when neither exists. */
export function detectZstd({ env = childBaseEnv(), spawnSyncImpl = spawnSync } = {}) {
  const probe = spawnSyncImpl('zstd', ['--version'], { env, stdio: 'ignore', windowsHide: true });
  if (probe?.status === 0) return 'cli';
  return typeof zlib.createZstdCompress === 'function' ? 'node' : null;
}

export function parseZstdLevel(value = DEFAULT_ZSTD_LEVEL) {
  const n = typeof value === 'string' && /^\d{1,2}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (!Number.isSafeInteger(n) || n < 1 || n > 19) fail('invalid_zstd_level');
  return n;
}

/**
 * { input: Writable, output: Readable, done: Promise } for compress or
 * decompress. 'none' is a pass-through. CLI stderr is ignored (never kept).
 */
export function codecStream({ compress, codec, level = DEFAULT_ZSTD_LEVEL, env = childBaseEnv() }, direction) {
  if (compress === 'none') {
    const pass = new PassThrough();
    return { input: pass, output: pass, done: finished(pass) };
  }
  if (compress !== 'zstd') fail('invalid_dump_compress');
  if (codec === 'cli') {
    const args = direction === 'compress' ? ['-q', `-${level}`, '-T0', '-c', '-'] : ['-q', '-d', '-c', '-'];
    const child = spawn('zstd', args, { env, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
    const done = new Promise((resolve, reject) => {
      child.once('error', () => reject(Object.assign(new Error('zstd_unavailable'), { code: 'zstd_unavailable' })));
      child.once('exit', code => code === 0 ? resolve() : reject(Object.assign(new Error('zstd_failed'), { code: 'zstd_failed' })));
    });
    done.catch(() => {});
    // A broken pipe on abort is reported through `done`, not as an unhandled stream error.
    child.stdin.on('error', () => {});
    return { input: child.stdin, output: child.stdout, done, destroy: () => child.kill('SIGKILL') };
  }
  if (codec === 'node') {
    const stream = direction === 'compress'
      ? zlib.createZstdCompress({ params: { [zlib.constants.ZSTD_c_compressionLevel]: level } })
      : zlib.createZstdDecompress();
    const done = finished(stream).catch(() => fail('zstd_failed'));
    done.catch(() => {});
    return { input: stream, output: stream, done, destroy: () => stream.destroy() };
  }
  fail('zstd_unavailable');
}

const deferred = () => {
  let resolve, reject;
  const promise = new Promise((a, b) => { resolve = a; reject = b; });
  promise.catch(() => {});
  return { promise, resolve, reject };
};

/**
 * Chunk a byte stream while it is produced and deliver it, verified and in
 * order, to `sink`. Copier lanes put chunks concurrently; the receiver
 * md5-checks each and re-requests only a mismatched one (up to
 * maxAttempts). At most `maxInFlight` chunks are held between producer and
 * receiver (backpressure). Returns counts plus sha256/md5 of the bytes sent
 * and received.
 */
export async function streamChunks({ source, sink, transport, copiers, chunkBytes, maxAttempts = DEFAULT_MAX_ATTEMPTS,
  maxInFlight = null, afterPut = null }) {
  const assignment = hexAssignment(copiers);
  const inFlightLimit = maxInFlight ?? assignment.length * 2;
  const lanes = assignment.map(() => Promise.resolve());
  const chunks = new Map(), arrivals = new Map();
  const arrival = index => { if (!arrivals.has(index)) arrivals.set(index, deferred()); return arrivals.get(index); };
  const ended = deferred(), aborted = deferred();
  let total = null, abortError = null, resent = 0;
  const abort = error => { if (!abortError) { abortError = error; aborted.reject(error); } };
  const sentHash = { sha256: createHash('sha256'), md5: createHash('md5'), size: 0 };
  const recvHash = { sha256: createHash('sha256'), md5: createHash('md5'), size: 0 };
  // Simple counting semaphore for in-flight chunks.
  let free = inFlightLimit;
  const waiting = [];
  const acquire = () => free > 0 ? (free--, Promise.resolve()) : Promise.race([new Promise(resolve => waiting.push(resolve)), aborted.promise]);
  const release = () => { const next = waiting.shift(); if (next) next(); else free++; };

  const put = index => {
    const entry = chunks.get(index);
    const lane = copierForDigest(entry.md5, assignment);
    const run = lanes[lane].then(async () => {
      if (abortError) return;
      await transport.put(index, entry.bytes);
      if (afterPut) await afterPut({ index, attempt: entry.attempts });
      arrival(index).resolve();
    });
    lanes[lane] = run.catch(error => abort(error));
  };

  const produce = async () => {
    let pending = [], pendingSize = 0, index = 0;
    const emit = async bytes => {
      await acquire();
      if (abortError) throw abortError;
      sentHash.sha256.update(bytes); sentHash.md5.update(bytes); sentHash.size += bytes.length;
      chunks.set(index, { bytes, md5: md5Hex(bytes), attempts: 1 });
      put(index++);
    };
    for await (const block of source) {
      if (abortError) throw abortError;
      let at = 0;
      while (at < block.length) {
        const take = Math.min(chunkBytes - pendingSize, block.length - at);
        pending.push(block.subarray(at, at + take)); pendingSize += take; at += take;
        if (pendingSize === chunkBytes) { await emit(Buffer.concat(pending)); pending = []; pendingSize = 0; }
      }
    }
    if (pendingSize) await emit(Buffer.concat(pending));
    total = index;
    ended.resolve();
  };

  const consume = async () => {
    for (let index = 0; ; index++) {
      const landed = arrival(index).promise.then(() => 'arrived');
      const first = await Promise.race([landed, ended.promise.then(() => 'ended'), aborted.promise]);
      if (first === 'ended' && index >= total) break;
      if (first === 'ended') await Promise.race([landed, aborted.promise]);
      const entry = chunks.get(index);
      let bytes;
      for (;;) {
        bytes = await transport.get(index);
        if (bytes.length === entry.bytes.length && md5Hex(bytes) === entry.md5) break;
        if (entry.attempts >= maxAttempts) fail('chunk_mismatch');
        entry.attempts++; resent++;
        arrivals.set(index, deferred());
        put(index);
        await Promise.race([arrival(index).promise, aborted.promise]);
      }
      recvHash.sha256.update(bytes); recvHash.md5.update(bytes); recvHash.size += bytes.length;
      if (!sink.write(bytes)) await Promise.race([once(sink, 'drain'), aborted.promise]);
      chunks.delete(index);
      await transport.remove?.(index);
      release();
    }
    sink.end();
  };

  const results = await Promise.allSettled([produce().catch(error => { abort(error); throw error; }),
    consume().catch(error => { abort(error); throw error; })]);
  const failure = results.find(result => result.status === 'rejected');
  if (failure) throw abortError || failure.reason;
  const digest = hash => ({ size: hash.size, sha256: hash.sha256.digest('hex'), md5: hash.md5.digest('hex') });
  const sent = digest(sentHash), received = digest(recvHash);
  return { chunks: total, resent, sent, received,
    ok: sent.size === received.size && sent.sha256 === received.sha256 && sent.md5 === received.md5 };
}

/**
 * Copy Storage objects whole, source → destination, fanned out by
 * md5(bucket/name) over the copier groups. Each object is spooled once on
 * the runner (for a sized upload), md5'd while downloaded, uploaded, and
 * the spool file is removed. Then verify per object and recopy only
 * mismatches. No tar, no compression, no splitting.
 */
export async function streamStorage({ reader, writer, spoolDir, copiers, perLane = 1, maxAttempts = DEFAULT_MAX_ATTEMPTS,
  excludeBuckets = [], excludeObjects = [], retry: retryIn = {}, adaptive = false, onConcurrency = null, onObject, onBytes, onSkippedBytes, sync = false, skipUnchanged = false, byteBudget = null }) {
  // adaptive: { start, min, max } files in flight, halved on a 429 and raised again when quiet (createAdaptiveLimiter).
  const limiter = adaptive ? createAdaptiveLimiter({ ...adaptive, onChange: onConcurrency }) : null;
  limiter?.announce();
  const retry = limiter ? { ...retryIn, onRateLimit: () => limiter.onRateLimit() } : retryIn;
  // Read-only, both sides, before any spool or copy: a refused key fails fast with storage_auth.
  await preflightStorage({ reader, writer, retry });
  await mkdir(spoolDir, { recursive: true, mode: 0o700 });
  const { buckets, objects } = await listIncludedObjects({ reader, excludeBuckets, excludeObjects });
  // sync (destination being replaced): upload new and changed files (every file unless skipUnchanged), check them,
  // and only THEN delete the files the source no longer has. Deletions are the very last write.
  let toCopy = objects, plan = null;
  if (sync) {
    plan = await planStorageSync({ writer, buckets, objects, excludeBuckets, excludeObjects, retry, skipUnchanged });
    toCopy = plan.upload;
  }
  // What the screen shows: files already in place (an earlier copy) count as done from the start, so a continuation reads
  // "399 of 800", a first copy "0 of 800".
  const credit = plan ? plan.unchanged.length : 0;
  // Display only (never billed): the bytes of the files already in place, so the volume on screen keeps pace with the file count.
  if (plan && onSkippedBytes) try { onSkippedBytes(plan.unchanged.reduce((sum, o) => sum + (o.size || 0), 0)); } catch { /* best effort */ }
  if (onObject) try { onObject(credit, objects.length); } catch { /* progress is best effort */ }
  const changes = () => plan && { uploaded: plan.upload.length, unchanged: plan.unchanged.length, deleted: plan.gone.length,
    bucketsDeleted: plan.goneBuckets.length, unchangedByEtag: plan.keptByEtag, unchangedByDate: plan.keptByDate };
  for (const bucket of buckets) await withRetry(() => writer.ensureBucket(bucket), retry);
  const copy = async object => {
    const path = join(spoolDir, String(object.n));
    try {
      const { size, md5 } = await withRetry(() => reader.download(object, path), retry);
      object.size = size; object.md5 = md5;
      delete object.kept; // now a normally copied file: verified by md5/digest from here on
      await withRetry(() => writer.upload(object, path), retry);
      limiter?.onSuccess();
    } finally { await rm(path, { force: true }); }
  };
  const lanesOf = list => fanOut(list, copiers, object => md5Hex(objectPath(object)));
  let done = 0;
  // Byte budget for files (the cap minus the database bytes billed): a file starts only if its size still fits, counting what
  // was already reserved by files started before it. The first file that does not fit stops all scheduling; uploads already
  // running finish. A size that cannot be read counts as not fitting (fail closed).
  let reserved = 0, stopped = false;
  const eachObject = async object => {
    if (byteBudget !== null) {
      if (stopped) return;
      const listed = object.listedSize;
      if (!Number.isSafeInteger(listed) || listed < 0 || reserved + listed > byteBudget) { stopped = true; return; }
      reserved += listed;
    }
    await copy(object);
    if (byteBudget !== null && Number.isSafeInteger(object.size)) reserved += object.size - object.listedSize;
    // Measured, once per object that reached the destination: skipped (unchanged) files and our own re-copies are
    // never billed.
    if (onBytes) try { onBytes(object.size); } catch { /* the meter must not stop a copy */ }
    done++;
    if (onObject) try { onObject(credit + done, objects.length); } catch { /* progress is best effort */ }
  };
  if (limiter) await runAdaptive(toCopy, limiter, eachObject); else await runLanes(lanesOf(toCopy), perLane, eachObject);
  // Budget used up: no verify, no deletion of anything on the destination. Files already uploaded stay.
  if (stopped) return { ok: false, budgetStopped: true, uploaded: done, objects: objects.length, concurrency: limiter?.stats() ?? null,
    rounds: [], extras: 0, index: { buckets, objects }, changes: plan && { ...changes(), deleted: 0, bucketsDeleted: 0 } };
  // The verify covers EVERY file, skipped ones included.
  const index = { buckets, objects };
  const rounds = [];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const { slots, slotsMismatched, recopy, extras, digested } = await compareStorage({ writer, index, copiers, deep: true });
    rounds.push({ attempt, slots, slotsMismatched, recopy: recopy.length, extras, digested });
    if (!slotsMismatched) {
      // Every source file is in place and checked: now (and only now) remove what the source no longer has.
      if (plan) await deleteGone({ writer, gone: plan.gone, goneBuckets: plan.goneBuckets, retry });
      return { ok: true, concurrency: limiter?.stats() ?? null, rounds, extras: plan ? 0 : extras, objects: objects.length, index, changes: changes() };
    }
    if (attempt === maxAttempts || !recopy.length) break;
    if (limiter) await runAdaptive(recopy, limiter, copy); else await runLanes(lanesOf(recopy), perLane, copy);
  }
  // Not all files checked out: nothing is deleted.
  return { ok: false, concurrency: limiter?.stats() ?? null, rounds, extras: rounds.at(-1)?.extras ?? 0, objects: objects.length, index,
    changes: plan && { ...changes(), deleted: 0, bucketsDeleted: 0 } };
}
