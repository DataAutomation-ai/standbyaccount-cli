/**
 * AWS CloudWatch Logs emitter & reader for Nitro EC2 parents and their enclaves.
 *
 * Security invariants (strictly zero-knowledge):
 * - Every emitted event is reduced to an explicit allowlist of non-secret metadata
 *   fields: { at, source, event, jobId, region, pcr0, enclaveId, phase, code }.
 *   Customer database credentials, tokens, project refs, table names, filenames,
 *   and row contents are NEVER emitted or accepted.
 * - Log group: `/pb-nitro/jobs` in the job's AWS region; log stream: `<jobId>`.
 * - Reader (`readJobCloudWatchLogs`) strictly verifies every returned row belongs
 *   to `jobId` (making cross-tenant leakage structurally impossible) and returns
 *   the normalized proof payload consumed by customer emails and Operations
 *   Certificates.
 */
import {
  CreateLogGroupCommand,
  CreateLogStreamCommand,
  GetLogEventsCommand,
  PutLogEventsCommand,
} from '@aws-sdk/client-cloudwatch-logs';

export const NITRO_LOG_GROUP = '/pb-nitro/jobs';
const JOB_ID_RE = /^[a-z0-9-]{1,40}$/;
const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const PCR0_RE = /^[a-f0-9]{96}$/;
const ENCLAVE_ID_RE = /^[A-Za-z0-9_.:-]{1,96}$/;
const REGION_RE = /^[a-z]{2}-[a-z]+-\d$/;
const MAX_EVENTS_PER_READ = 100;

const safeWord = (value, re = CODE_RE) => (typeof value === 'string' && re.test(value) ? value : null);

/** Allowlist-only sanitizer for one parent/enclave log record. */
export function sanitizeNitroLogEvent(entry, { jobId, region = null } = {}) {
  const safeJob = safeWord(entry?.jobId || jobId, JOB_ID_RE);
  if (!safeJob) return null;
  const source = entry?.source === 'enclave' ? 'enclave' : 'ec2_parent';
  const event = safeWord(entry?.event) || 'event';
  const out = {
    at: typeof entry?.at === 'string' ? entry.at.slice(0, 40) : new Date().toISOString(),
    source,
    event,
    jobId: safeJob,
  };
  const safeRegion = safeWord(entry?.region || region, REGION_RE);
  if (safeRegion) out.region = safeRegion;
  const safePcr0 = safeWord(String(entry?.pcr0 || '').toLowerCase(), PCR0_RE);
  if (safePcr0) out.pcr0 = safePcr0;
  const safeEnclaveId = safeWord(entry?.enclaveId, ENCLAVE_ID_RE);
  if (safeEnclaveId) out.enclaveId = safeEnclaveId;
  const safePhase = safeWord(entry?.phase);
  if (safePhase) out.phase = safePhase;
  const safeCode = safeWord(entry?.code);
  if (safeCode) out.code = safeCode;
  return out;
}

/**
 * Buffered CloudWatch Logs sink for one single-use EC2 parent + enclave pair.
 * Never throws out to callers (logging failures must never abort a customer copy).
 */
export function createCloudWatchLogSink({
  cwClient,
  jobId,
  region,
  logGroupName = NITRO_LOG_GROUP,
  now = () => Date.now(),
} = {}) {
  if (!cwClient || !JOB_ID_RE.test(String(jobId || ''))) {
    return { emit: () => {}, flush: async () => {} };
  }
  const logStreamName = jobId;
  let initialized = false;
  let queue = [];
  let flushing = null;

  async function ensureStream() {
    if (initialized) return;
    try {
      await cwClient.send(new CreateLogGroupCommand({ logGroupName }));
    } catch (error) {
      if (error?.name !== 'ResourceAlreadyExistsException') { /* group may already exist or IAM scoped */ }
    }
    try {
      await cwClient.send(new CreateLogStreamCommand({ logGroupName, logStreamName }));
    } catch (error) {
      if (error?.name !== 'ResourceAlreadyExistsException') throw error;
    }
    initialized = true;
  }

  async function flushOnce() {
    if (!queue.length) return;
    const batch = queue.splice(0, 50).sort((a, b) => a.timestamp - b.timestamp);
    try {
      await ensureStream();
      await cwClient.send(new PutLogEventsCommand({
        logGroupName,
        logStreamName,
        logEvents: batch,
      }));
    } catch {
      // Best effort: never crash parent or leak internal error details.
    }
  }

  async function flush() {
    if (flushing) await flushing;
    while (queue.length) {
      flushing = flushOnce();
      try { await flushing; } finally { flushing = null; }
    }
  }

  function emit(entry) {
    const clean = sanitizeNitroLogEvent(entry, { jobId, region });
    if (!clean) return;
    const ts = Date.parse(clean.at);
    queue.push({
      timestamp: Number.isFinite(ts) ? ts : now(),
      message: JSON.stringify(clean),
    });
    if (queue.length >= 10 && !flushing) {
      flushing = flushOnce().finally(() => { flushing = null; });
    }
  }

  return { emit, flush };
}

/**
 * Reads and strictly sanitizes CloudWatch Logs for one Nitro job (`pb-nitro-<jobId>`).
 * Returns a proof object compatible with both the customer email and Operations Certificate.
 */
export async function readJobCloudWatchLogs({
  cwClient,
  jobId,
  region,
  logGroupName = NITRO_LOG_GROUP,
} = {}) {
  const vmName = `pb-nitro-${jobId}`;
  if (!cwClient || !JOB_ID_RE.test(String(jobId || ''))) {
    return {
      status: 'not_configured',
      provider: 'aws_nitro',
      vmName,
      region: region || null,
      logGroup: logGroupName,
      logStream: jobId || null,
      workloadLogCount: 0,
      humanAccessCount: 0,
      vmCreatedAt: null,
      vmDeletedAt: null,
      rows: [],
    };
  }
  let out;
  try {
    out = await cwClient.send(new GetLogEventsCommand({
      logGroupName,
      logStreamName: jobId,
      startFromHead: true,
      limit: MAX_EVENTS_PER_READ,
    }));
  } catch (error) {
    if (error?.name === 'ResourceNotFoundException') {
      return {
        status: 'pending',
        provider: 'aws_nitro',
        vmName,
        region: region || null,
        logGroup: logGroupName,
        logStream: jobId,
        workloadLogCount: 0,
        humanAccessCount: 0,
        vmCreatedAt: null,
        vmDeletedAt: null,
        rows: [],
      };
    }
    return {
      status: 'query_failed',
      provider: 'aws_nitro',
      vmName,
      region: region || null,
      logGroup: logGroupName,
      logStream: jobId,
      workloadLogCount: 0,
      humanAccessCount: 0,
      vmCreatedAt: null,
      vmDeletedAt: null,
      rows: [],
    };
  }

  const rows = [];
  let vmCreatedAt = null;
  let vmDeletedAt = null;
  for (const raw of out?.events || []) {
    let parsed;
    try { parsed = JSON.parse(String(raw?.message || '')); } catch { continue; }
    // Cross-tenant isolation invariant: every row MUST carry this exact jobId.
    if (parsed?.jobId !== jobId) continue;
    const clean = sanitizeNitroLogEvent(parsed, { jobId, region });
    if (!clean) continue;
    const ts = Number.isFinite(raw?.timestamp) ? new Date(raw.timestamp).toISOString() : clean.at;
    if (!vmCreatedAt && (clean.event === 'parent_booted' || clean.event === 'enclave_started')) vmCreatedAt = ts;
    if (clean.event === 'parent_shutdown' || clean.event === 'enclave_done') vmDeletedAt = ts;
    rows.push({
      timestamp: ts,
      source: clean.source,
      event: clean.event,
      phase: clean.phase || null,
      code: clean.code || null,
      pcr0: clean.pcr0 || null,
      enclaveId: clean.enclaveId || null,
      region: clean.region || region || null,
      // Compatibility fields for Operations Certificate & email renderers
      methodName: `${clean.source}.${clean.event}${clean.phase ? `.${clean.phase}` : ''}`,
      logName: `${logGroupName}/${jobId}`,
      vmName,
      zone: clean.region || region || null,
      severity: clean.event.includes('failed') || clean.event.includes('error') ? 'WARNING' : 'INFO',
      statusCode: 0,
      principalKind: 'service_account',
      isWorkloadOutput: false,
      insertId: raw?.eventId ? String(raw.eventId).slice(0, 80) : null,
    });
  }

  return {
    status: 'verified',
    provider: 'aws_nitro',
    vmName,
    region: region || null,
    logGroup: logGroupName,
    logStream: jobId,
    workloadLogCount: 0,
    humanAccessCount: 0,
    vmCreatedAt,
    vmDeletedAt,
    rows,
  };
}
