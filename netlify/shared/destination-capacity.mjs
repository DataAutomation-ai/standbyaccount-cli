/**
 * What the destination Supabase project can hold, read with the customer's own
 * destination OAuth token. Every read is optional: an endpoint the token cannot
 * reach is reported as "unreadable" with a dashboard link, never guessed.
 *
 * Endpoints (Supabase Management API, https://api.supabase.com/api/v1):
 *   GET /v1/projects/{ref}                    organization_slug
 *   GET /v1/organizations/{slug}              plan (free | pro | team | enterprise | platform)
 *   GET /v1/projects/{ref}/billing/addons     compute_instance variant (ci_micro, ci_small, ...)
 *   GET /v1/projects/{ref}/config/disk        attributes.size_gb
 *   GET /v1/projects/{ref}/config/disk/util   metrics.fs_size_bytes / fs_avail_bytes / fs_used_bytes
 *   GET /v1/projects/{ref}/config/disk/autoscale  growth_percent / max_size_gb
 * The org Spend Cap is not exposed by the Management API, so it is always unreadable here.
 *
 * Facts (https://supabase.com/docs/guides/platform/database-size, /compute-and-disk):
 *   Free: fixed 2 GB disk, no autoscale, Nano compute.
 *   Pro and up: disk autoscales; past 8 GB on Pro only with the Spend Cap off.
 */
const API = 'https://api.supabase.com/v1';
/**
 * Free plan hard limits (https://supabase.com/docs/guides/platform/database-size,
 * https://supabase.com/docs/guides/platform/manage-your-usage/storage-size, https://supabase.com/pricing):
 * 500 MB database size quota and 1 GB Storage; neither grows on the Free plan.
 */
export const FREE_DB_BYTES = 500 * 1024 * 1024;
export const FREE_STORAGE_BYTES = 1024 * 1024 * 1024;
const REF_RE = /^[a-z0-9]{20}$/;
const SLUG_RE = /^[\w-]{1,64}$/;
export const DASHBOARD = {
  billing: slug => `https://supabase.com/dashboard/org/${slug || '_'}/billing`,
  compute: ref => `https://supabase.com/dashboard/project/${ref}/settings/compute-and-disk`,
};

/** Each read is bounded: these run inside the synchronous start budget, and a slow read counts as unreadable. */
const READ_TIMEOUT_MS = 4000;

/** A failed read still returns null, but when `statuses` and `name` are given it records why:
 *  the HTTP status (e.g. 403), 'timeout' or 'error'. Status codes only, never a token or a body. */
async function getJson(fetchImpl, url, token, statuses = null, name = null) {
  const note = v => { if (statuses && name) statuses[name] = v; };
  try {
    const res = await fetchImpl(url, {
      redirect: 'error', signal: AbortSignal.timeout(READ_TIMEOUT_MS),
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    });
    note(res.status);
    if (!res.ok) return null;
    return await res.json();
  } catch (error) { note(error?.name === 'TimeoutError' || error?.name === 'AbortError' ? 'timeout' : 'error'); return null; }
}
const num = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);

/** Compute name from an addon variant id, e.g. ci_micro -> Micro, ci_2xlarge -> 2XL. */
export function computeName(variantId) {
  const m = /^ci_(.+)$/.exec(String(variantId || ''));
  if (!m) return null;
  const k = m[1];
  const base = { nano: 'Nano', micro: 'Micro', small: 'Small', medium: 'Medium', large: 'Large', xlarge: 'XL' };
  if (base[k]) return base[k];
  const x = /^(\d+)xlarge(.*)$/.exec(k);
  return x ? `${x[1]}XL${x[2] ? ` (${x[2].replace(/_/g, ' ').trim()})` : ''}` : k;
}

export async function fetchDestinationCapacity({ token, projectRef, fetchImpl = fetch }) {
  const ref = String(projectRef || '');
  if (!token || !REF_RE.test(ref)) return null;
  const p = `${API}/projects/${ref}`;
  const readStatus = {};
  const [project, addons, disk, util, autoscale] = await Promise.all([
    getJson(fetchImpl, p, token, readStatus, 'project'),
    getJson(fetchImpl, `${p}/billing/addons`, token, readStatus, 'addons'),
    getJson(fetchImpl, `${p}/config/disk`, token, readStatus, 'disk'),
    getJson(fetchImpl, `${p}/config/disk/util`, token, readStatus, 'diskUsage'),
    getJson(fetchImpl, `${p}/config/disk/autoscale`, token, readStatus, 'autoscale'),
  ]);
  const slug = SLUG_RE.test(project?.organization_slug || '') ? project.organization_slug : null;
  if (project && !slug) readStatus.organization = 'no_org_slug';
  const org = slug ? await getJson(fetchImpl, `${API}/organizations/${slug}`, token, readStatus, 'organization') : null;
  const plan = typeof org?.plan === 'string' ? org.plan : null;
  let compute = null;
  if (Array.isArray(addons?.selected_addons)) {
    const ci = addons.selected_addons.find(a => a?.type === 'compute_instance');
    compute = computeName(ci?.variant?.id);
  }
  // Free plan projects run Nano (compute-and-disk docs); only say so when the plan was read.
  if (!compute && plan === 'free') compute = 'Nano';
  const m = util?.metrics || {};
  return {
    projectRef: ref,
    plan,
    spendCap: null, // not exposed by the Management API
    compute,
    diskSizeGb: num(disk?.attributes?.size_gb),
    diskUsedBytes: num(m.fs_used_bytes),
    diskAvailBytes: num(m.fs_avail_bytes),
    autoscale: autoscale && typeof autoscale === 'object'
      ? { growthPercent: num(autoscale.growth_percent), maxSizeGb: num(autoscale.max_size_gb) }
      : null,
    links: { billing: DASHBOARD.billing(slug), compute: DASHBOARD.compute(ref) },
    readStatus,
  };
}

/**
 * Plain warnings for the destination. Codes only; the UI words them.
 *   space_short      free disk is smaller than the copy estimate
 *   free_fixed_disk  Free plan: fixed 2 GB disk, no autoscale
 *   spend_cap_unknown paid plan: autoscale past 8 GB on Pro needs Spend Cap off, and we cannot read it
 *   disk_growth_off  paid plan: disk auto-growth is not enabled on the destination
 *   slow_compute     Nano or Micro
 *   unreadable:<item> item could not be read
 */
export function assessDestination(cap, estimateBytes, source = {}) {
  if (!cap) return { warnings: ['unreadable:all'] };
  const warnings = [];
  if (cap.plan === 'free' && (num(source.dbBytes) > FREE_DB_BYTES || num(source.storageBytes) > FREE_STORAGE_BYTES)) {
    warnings.push('free_source_too_big');
  }
  const est = num(estimateBytes);
  if (cap.diskAvailBytes !== null && est !== null && cap.diskAvailBytes < est) warnings.push('space_short');
  if (cap.plan === 'free') warnings.push('free_fixed_disk');
  else if (cap.plan === 'pro') warnings.push('spend_cap_unknown');
  // null means Supabase's default growth, not off. Only an explicit 0 is off.
  if (cap.plan !== 'free' && cap.autoscale?.growthPercent === 0) warnings.push('disk_growth_off');
  if (cap.compute === 'Nano' || cap.compute === 'Micro') warnings.push('slow_compute');
  for (const [k, v] of [['plan', cap.plan], ['compute', cap.compute], ['disk', cap.diskAvailBytes], ['autoscale', cap.autoscale]]) {
    if (v === null) warnings.push(`unreadable:${k}`);
  }
  warnings.push('unreadable:spend_cap');
  return { warnings };
}

/** What the browser gets: numbers and codes, no tokens. */
export function publicDestination(cap, estimateBytes, source = {}) {
  const { warnings } = assessDestination(cap, estimateBytes, source);
  if (!cap) return { warnings };
  const gb = b => (b === null ? null : Math.round((b / 1e9) * 100) / 100);
  return {
    plan: cap.plan, compute: cap.compute, diskSizeGb: cap.diskSizeGb,
    diskUsedGb: gb(cap.diskUsedBytes), diskFreeGb: gb(cap.diskAvailBytes),
    autoscaleMaxGb: cap.autoscale?.maxSizeGb ?? null, links: cap.links, warnings,
    ...(cap.readStatus ? { readStatus: cap.readStatus } : {}),
  };
}

/**
 * The picker list with each project's org plan, read from GET /v1/organizations/{slug}
 * (OAuth scope organizations:read). One read per org; a failed read leaves plan null.
 * Free-plan projects get the warning code free_plan_limits.
 */
export async function withOrgPlans({ token, projects, fetchImpl = fetch }) {
  if (!Array.isArray(projects)) return [];
  const slugs = [...new Set(projects.map(p => p?.orgSlug).filter(s => SLUG_RE.test(s || '')))];
  const orgs = new Map(await Promise.all(slugs.map(async slug => {
    const org = await getJson(fetchImpl, `${API}/organizations/${slug}`, token);
    return [slug, { plan: typeof org?.plan === 'string' ? org.plan : null, name: typeof org?.name === 'string' ? org.name.slice(0, 120) : null }];
  })));
  return projects.map(p => {
    const { plan = null, name = null } = orgs.get(p?.orgSlug) || {};
    // orgName: shown under the project list, so the customer sees which organization this sign-in covers.
    return { ...p, ...(plan ? { plan } : {}), ...(name ? { orgName: name } : {}), ...(plan === 'free' ? { warnings: ['free_plan_limits'] } : {}) };
  });
}

/** Paid plans whose disk autoscale is not stopped by a Spend Cap (Spend Cap is a Pro-plan setting, cost-control docs). */
const NO_SPEND_CAP_PLANS = new Set(['team', 'enterprise', 'platform']);

/**
 * Hard blocks for the destination, enforced by the backend precheck and start.
 * `size` is what this copy will write: { dbBytes, storageBytes, estimateBytes } from the
 * precheck of the current selection.
 *
 * Free plan: block when the database part > 500 MB or the Storage part > 1 GB.
 * Paid plan: block when auto-growth is not verified AND free disk < database part.
 *   Auto-growth is verified only on Team/Enterprise/Platform with a readable autoscale
 *   config (growth_percent > 0). On Pro the Spend Cap decides growth past 8 GB and the
 *   Management API does not expose it, so Pro growth is "unverified": Pro passes only
 *   when the current free disk already covers the copy (or after a manual disk increase).
 * Unreadable values never pass silently:
 *   plan unreadable                      -> destination_plan_unverified
 *   paid, growth unverified, free disk unreadable -> destination_disk_unverified
 */
/** Restore disk headroom multiplier (WAL + index rebuild + temp sort overhead during psql/pg_restore). */
export const RESTORE_DISK_HEADROOM = 1.4;
/** DB size above which a Nano or Micro destination triggers a strong runner-hour cost advisory. */
export const SLOW_COMPUTE_ADVISORY_BYTES = 100 * 1024 * 1024;
const BYTES_PER_DECIMAL_GB = 1e9;

/** Blocks that only mean "could not be read": the copier never stops a copy for these. */
export const UNVERIFIED_DESTINATION_BLOCKS = Object.freeze(['destination_plan_unverified', 'destination_disk_unverified']);

export function destinationBlocks(cap, size = {}, { headroom = 1, scrubDestination = false } = {}) {
  const db = num(size.dbBytes) ?? 0;
  const storage = num(size.storageBytes) ?? 0;
  const requiredDb = Math.ceil(db * Math.max(1, Number(headroom) || 1));
  if (!cap || !cap.plan) return ['destination_plan_unverified'];
  if (cap.plan === 'free') {
    return db > FREE_DB_BYTES || storage > FREE_STORAGE_BYTES ? ['destination_free_limit'] : [];
  }
  const growthVerified = NO_SPEND_CAP_PLANS.has(cap.plan) && (cap.autoscale?.growthPercent ?? 0) > 0;
  const maxSizeBytes = cap.autoscale?.maxSizeGb != null ? cap.autoscale.maxSizeGb * BYTES_PER_DECIMAL_GB : null;
  const reclaimable = scrubDestination && cap.diskUsedBytes != null ? Math.floor(cap.diskUsedBytes * 0.85) : 0;
  const projectedUsedAfter = Math.max(0, (cap.diskUsedBytes ?? 0) - reclaimable) + requiredDb;
  if (maxSizeBytes !== null && projectedUsedAfter > maxSizeBytes) {
    return ['destination_autoscale_ceiling'];
  }
  if (growthVerified) return [];
  if (cap.diskAvailBytes === null || cap.diskAvailBytes === undefined) return ['destination_disk_unverified'];
  const effectiveAvail = cap.diskAvailBytes + reclaimable;
  return effectiveAvail < requiredDb ? ['destination_disk_short'] : [];
}

/**
 * Interactive Fail-Early Preflight evaluation (run while the confidential runner is open,
 * before a single byte is written). Returns a structured scorecard of checks:
 *   - Destination Supabase disk headroom (1.4x restore margin), autoscale & maxSizeGb ceiling
 *   - Nano / Micro CPU cost & duration warning (when DB > 100 MB, even if disk passes)
 *   - Every attached OAuth / S3 storage vault reachability & free quota vs. estimated capsule bytes
 *   - Multi-route & toleratePartialFailure summary
 */
export function evaluateFailEarlyPreflight({
  route = 'direct',
  source = {},
  sourceRef = null,
  destinationCap = null,
  destinationBlank = null,
  destinationCounts = null,
  scrubDestination = false,
  vaultChecks = [],
  toleratePartialFailure = false,
} = {}) {
  const dbBytes = num(source.dbBytes) ?? 0;
  const storageBytes = num(source.storageBytes) ?? 0;
  const estimateBytes = num(source.estimateBytes) ?? (dbBytes + storageBytes);
  const requiredDbBytes = Math.ceil(dbBytes * RESTORE_DISK_HEADROOM);
  const checks = [];
  let blocked = false;

  // Classify destination readiness: blank vs incremental-ready (matching Portabase copy marker) vs occupied-other.
  const cleanSourceRef = typeof sourceRef === 'string' && REF_RE.test(sourceRef.trim().toLowerCase())
    ? sourceRef.trim().toLowerCase()
    : null;
  const matchesCopyMarker = marker => {
    if (!cleanSourceRef || typeof marker !== 'string') return false;
    const trimmed = marker.trim();
    return trimmed === `portabase-copy v1 source=${cleanSourceRef}` || trimmed === `portabase:copy-of:${cleanSourceRef}`;
  };
  let destinationState = 'unknown';
  let existingCounts = null;
  if (destinationCounts && typeof destinationCounts === 'object') {
    const relations = num(destinationCounts.relations) ?? 0;
    const users = num(destinationCounts.users) ?? 0;
    const buckets = num(destinationCounts.buckets) ?? 0;
    const objects = num(destinationCounts.objects) ?? 0;
    const marker = typeof destinationCounts.marker === 'string' ? destinationCounts.marker.trim() : null;
    existingCounts = { relations, users, buckets, objects };
    if (relations === 0 && users === 0 && buckets === 0 && objects === 0 && !marker) {
      destinationState = 'blank';
    } else if (matchesCopyMarker(marker)) {
      destinationState = 'incremental_ready';
    } else {
      destinationState = 'occupied_other';
    }
  } else if (destinationBlank === true) {
    destinationState = 'blank';
  } else if (destinationBlank === false) {
    destinationState = 'occupied_other';
  }

  const needsSupabaseTarget = route === 'direct' || route === 'vault-to-supabase';
  if (needsSupabaseTarget) {
    if (destinationState === 'incremental_ready') {
      checks.push({
        id: 'destination-blank',
        status: 'pass',
        title: 'Destination ready for incremental update',
        detail: `Matched StandbyAccount copy marker for this source project (${existingCounts.relations} tables, ${existingCounts.objects} Storage files already present) — unchanged Storage files will be skipped automatically.`,
        code: 'destination_incremental_ready',
      });
    } else if (destinationState === 'occupied_other' && !scrubDestination) {
      checks.push({
        id: 'destination-blank',
        status: 'fail',
        title: 'Destination project is not empty',
        detail: existingCounts
          ? `Found ${existingCounts.relations} tables, ${existingCounts.users} auth users, and ${existingCounts.objects} Storage files with no matching StandbyAccount copy marker. Enable “Scrub entire destination project” (or choose a fresh project) before sealing.`
          : 'First runs require a blank destination project. Enable “Scrub entire destination project” (or choose a fresh project) before sealing.',
      });
      blocked = true;
    } else if (destinationState === 'occupied_other' && scrubDestination) {
      checks.push({
        id: 'destination-blank',
        status: 'warn',
        title: 'Destination will be scrubbed clean first',
        detail: 'Confirmed: user schemas, auth rows, Storage buckets/files, and Edge Functions on the destination will be wiped blindly before copying.',
      });
    } else if (destinationState === 'blank') {
      checks.push({
        id: 'destination-blank',
        status: 'pass',
        title: 'Destination project is blank',
        detail: 'Ready for a clean first run (0 tables, 0 auth users, 0 Storage files).',
      });
    }

    const blocks = destinationBlocks(destinationCap, { dbBytes, storageBytes }, { headroom: RESTORE_DISK_HEADROOM, scrubDestination });
    const hardBlocks = blocks.filter(b => !UNVERIFIED_DESTINATION_BLOCKS.includes(b));
    if (hardBlocks.length) {
      blocked = true;
      const reason = hardBlocks[0];
      const msg = reason === 'destination_free_limit'
        ? 'Destination is on Supabase Free (500 MB DB / 1 GB Storage hard cap). Upgrade the destination before running.'
        : reason === 'destination_autoscale_ceiling'
          ? `Destination disk autoscale max (${destinationCap?.autoscale?.maxSizeGb ?? '?'} GB) is below the ${(requiredDbBytes / 1e9).toFixed(2)} GB needed (including 1.4× restore headroom).`
          : `Destination free disk is below the ${(requiredDbBytes / 1e9).toFixed(2)} GB needed (1.4× restore headroom) and verified auto-growth is not active.`;
      checks.push({
        id: 'destination-disk',
        status: 'fail',
        title: 'Insufficient destination disk or autoscale headroom',
        detail: msg,
        code: reason,
        link: destinationCap?.links?.compute || null,
      });
    } else if (blocks.length) {
      checks.push({
        id: 'destination-disk',
        status: 'warn',
        title: 'Destination disk capacity could not be fully verified',
        detail: 'Ensure the destination has at least 1.4× your database size free or auto-growth enabled (with Pro Spend Cap off past 8 GB).',
        code: blocks[0],
        link: destinationCap?.links?.compute || null,
      });
    } else {
      const autoLabel = (destinationCap?.autoscale?.growthPercent ?? 0) > 0
        ? `Auto-growth enabled${destinationCap?.autoscale?.maxSizeGb ? ` (max ${destinationCap.autoscale.maxSizeGb} GB)` : ''}`
        : 'Adequate free disk headroom';
      checks.push({
        id: 'destination-disk',
        status: 'pass',
        title: 'Destination disk & headroom verified',
        detail: `${autoLabel} · covers ${(requiredDbBytes / 1e9).toFixed(2)} GB required (1.4× restore margin).`,
      });
    }

    // Nano / Micro CPU cost & speed advisory — even when disk space is sufficient!
    if (destinationCap && (destinationCap.compute === 'Nano' || destinationCap.compute === 'Micro')) {
      const heavy = dbBytes >= SLOW_COMPUTE_ADVISORY_BYTES;
      checks.push({
        id: 'destination-compute',
        status: 'warn',
        title: `Destination is on ${destinationCap.compute} compute${heavy ? ' — will run much slower' : ''}`,
        detail: heavy
          ? `Even with adequate storage, restoring a ${(dbBytes / 1e9).toFixed(2)} GB database onto a ${destinationCap.compute} CPU takes proportionately much longer and consumes more StandbyAccount runner hours than temporarily upgrading the destination to Small or Medium for the copy.`
          : `Your destination is running ${destinationCap.compute} compute. Larger databases restore significantly faster on Small or Medium compute.`,
        code: 'slow_compute_advisory',
        link: destinationCap?.links?.compute || null,
      });
    } else if (destinationCap?.compute) {
      checks.push({
        id: 'destination-compute',
        status: 'pass',
        title: `Destination compute: ${destinationCap.compute}`,
        detail: 'Compute size is well-suited for restore throughput.',
      });
    }
  }

  // Vault destination checks (Dropbox, Google Drive, OneDrive, Box, S3, rclone)
  const failedVaults = [];
  for (const v of vaultChecks || []) {
    const label = v.label || v.provider;
    if (v.status === 'ok' && v.fits === false) {
      failedVaults.push(v.provider);
      checks.push({
        id: `vault-${v.provider}`,
        status: toleratePartialFailure && route === 'vault-to-supabase' ? 'warn' : 'fail',
        title: `${label}: insufficient free space`,
        detail: `Free space (${v.freeBytes != null ? `${(v.freeBytes / 1e9).toFixed(2)} GB` : 'unknown'}) is less than estimated capsule size (${(estimateBytes / 1e9).toFixed(2)} GB).${toleratePartialFailure && route === 'vault-to-supabase' ? ' Direct Supabase fallback is enabled.' : ''}`,
        code: 'vault_space_short',
      });
    } else if (v.status === 'auth_refused' || v.status === 'unreachable') {
      failedVaults.push(v.provider);
      checks.push({
        id: `vault-${v.provider}`,
        status: toleratePartialFailure && route === 'vault-to-supabase' ? 'warn' : 'fail',
        title: `${label}: ${v.status === 'auth_refused' ? 'credentials refused' : 'unreachable'}`,
        detail: toleratePartialFailure && route === 'vault-to-supabase'
          ? 'This vault is currently unavailable. Because partial-failure fallback is ON, the runner can still complete the direct Supabase restoration.'
          : 'Re-authorize or verify credentials before sealing.',
        code: `vault_${v.status}`,
      });
    } else if (v.status === 'ok') {
      checks.push({
        id: `vault-${v.provider}`,
        status: 'pass',
        title: `${label}: connected & ready`,
        detail: v.freeBytes != null
          ? `${(v.freeBytes / 1e9).toFixed(2)} GB free — fits estimated ${(estimateBytes / 1e9).toFixed(2)} GB capsule.`
          : 'Credentials verified inside your sealed runner.',
      });
    } else {
      checks.push({
        id: `vault-${v.provider}`,
        status: 'warn',
        title: `${label}: quota unreadable`,
        detail: 'Connection succeeded, but free space could not be verified automatically.',
      });
    }
  }

  if (failedVaults.length > 0 && !(toleratePartialFailure && route === 'vault-to-supabase')) {
    blocked = true;
  }

  const toGb = b => (b == null ? null : Math.round((b / BYTES_PER_DECIMAL_GB) * 100) / 100);
  const destinationMetrics = needsSupabaseTarget ? {
    plan: destinationCap?.plan || null,
    compute: destinationCap?.compute || null,
    diskSizeGb: destinationCap?.diskSizeGb ?? null,
    diskUsedGb: toGb(destinationCap?.diskUsedBytes ?? null),
    diskFreeGb: toGb(destinationCap?.diskAvailBytes ?? null),
    autoscaleGrowthPercent: destinationCap?.autoscale?.growthPercent ?? null,
    autoscaleMaxSizeGb: destinationCap?.autoscale?.maxSizeGb ?? null,
    requiredDbGb: toGb(requiredDbBytes),
    destinationState,
    canAcceptIncremental: destinationState === 'incremental_ready' || destinationState === 'blank',
    existingCounts,
  } : null;

  return {
    ok: !blocked,
    blocked,
    route,
    requiredDbBytes,
    estimateBytes,
    toleratePartialFailure,
    destinationMetrics,
    checks,
  };
}
