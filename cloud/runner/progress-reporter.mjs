/**
 * Live transfer progress relay.
 *
 * The engine reports byte counters over its IPC channel; this reporter
 * forwards them to the control plane. Progress is best effort: every error is
 * swallowed, and a report never fails or delays a job.
 *
 * At most one request is in flight. A report that arrives while a request is
 * running replaces the pending one, so a slow network never queues a backlog.
 */

const PHASES = ['db', 'storage', 'verify', 'done', 'failed'];
const DRAIN_TIMEOUT_MS = 3000;
const PROGRESS_PATH = '/api/cloud/transfer-progress';

function cloudUrl(baseUrl, path) {
  let url;
  try { url = new URL(baseUrl); } catch { throw Object.assign(new Error('invalid_cloud_url'), { code: 'invalid_cloud_url' }); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw Object.assign(new Error('invalid_cloud_url'), { code: 'invalid_cloud_url' });
  }
  return `${url.origin}${path}`;
}

const isCounter = value => Number.isSafeInteger(value) && value >= 0;

/**
 * @param {object} options
 * @param {typeof fetch} options.fetchImpl
 * @param {string} options.baseUrl control-plane origin
 * @param {string} options.agentToken runner credential (never the customer token)
 * @param {string} options.runnerId
 * @param {string} options.jobId
 * @returns {{ push: (event: object) => void, finish: (event: object) => Promise<void>, drain: () => Promise<void> }}
 */
export function createProgressReporter({
  fetchImpl = globalThis.fetch,
  baseUrl,
  agentToken,
  runnerId,
  jobId,
} = {}) {
  let pending = null;
  let running = null;
  let closed = false;

  /** Keep only well-formed counters; drop everything else. */
  const sanitize = event => {
    if (!event || typeof event !== 'object') return null;
    if (!PHASES.includes(event.phase)) return null;
    if (!isCounter(event.bytesDone)) return null;
    const report = { phase: event.phase, bytesDone: event.bytesDone, bytesTotal: null, objectsDone: 0, objectsTotal: null };
    if (isCounter(event.bytesTotal)) report.bytesTotal = event.bytesTotal;
    if (isCounter(event.objectsDone)) report.objectsDone = event.objectsDone;
    if (isCounter(event.objectsTotal)) report.objectsTotal = event.objectsTotal;
    return report;
  };

  const send = async event => {
    try {
      const response = await fetchImpl(cloudUrl(baseUrl, PROGRESS_PATH), {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          version: 2,
          runnerId,
          jobId,
          phase: event.phase,
          bytesDone: event.bytesDone,
          bytesTotal: event.bytesTotal,
          objectsDone: event.objectsDone,
          objectsTotal: event.objectsTotal,
        }),
      });
      if (response && typeof response.text === 'function') {
        try { await response.text(); } catch { /* the body is not needed */ }
      }
    } catch { /* progress is best effort: never fail a job for it */ }
  };

  const pump = async () => {
    while (pending) {
      const event = pending;
      pending = null;
      await send(event);
    }
  };

  const start = () => {
    if (running) return running;
    running = pump().finally(() => {
      running = null;
      if (pending) start();
    });
    return running;
  };

  return {
    /** Queue the latest counters. Only the newest report is kept. */
    push(event) {
      if (closed) return;
      const report = sanitize(event);
      if (!report) return;
      pending = report;
      void start();
    },

    /** Queue the terminal report and wait until it has been handed to the network. */
    async finish({ phase = 'done', bytesDone = 0 } = {}) {
      closed = true;
      const report = sanitize({ phase, bytesDone: isCounter(bytesDone) ? bytesDone : 0 });
      if (report) pending = report;
      await start();
    },

    /** Wait for the in-flight request, but never longer than three seconds. */
    async drain() {
      const current = running;
      if (!current) return;
      await Promise.race([
        current.catch(() => {}),
        new Promise(resolve => { setTimeout(resolve, DRAIN_TIMEOUT_MS); }),
      ]);
    },
  };
}
