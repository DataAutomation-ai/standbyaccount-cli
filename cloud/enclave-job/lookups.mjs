/**
 * Sealed lookups (docs/KEY_HANDOFF.md): the setup screen's read-only questions about the projects the customer signed in
 * for (sizes, Settings features, table/bucket inventory, one bucket's file list), answered INSIDE the attested copier
 * with the sign-in it already holds. The browser's request is sealed to the copier; the answer is sealed to a one-time
 * reply key the browser made for that request. Netlify only relays ciphertext, so it never holds or sees a Supabase
 * token, the project list the token reaches, or any answer.
 *
 * Read-only by construction: the only calls are the fixed statements on Supabase's read-only query route (the same
 * modules the retired website path used) and two read-only disk GETs. A project the sign-in did not list is refused.
 * Pure of Blobs and env: `fetchImpl` and `token` are passed in.
 */
import { REF_RE } from '../../cloud/helper/pb-inventory/handler.mjs';
import { runReadOnly } from '../../netlify/shared/copy-inventory.mjs';
import { fetchProjectDisk, sizeProject, sizeProjects, sizeRefsFrom } from '../../netlify/shared/project-size.mjs';
import { detectProjectFeatures } from '../../netlify/shared/project-features.mjs';
import { bucketRefFrom, fetchBucketFiles, fetchProjectInventory } from '../../netlify/shared/project-inventory.mjs';

export const LOOKUP_KINDS = Object.freeze(['sizes', 'features', 'inventory', 'bucketFiles']);
const KEYS = Object.freeze({
  sizes: ['kind', 'refs', 'replyKey', 'side'],
  features: ['kind', 'ref', 'replyKey', 'side'],
  inventory: ['kind', 'ref', 'replyKey', 'side'],
  bucketFiles: ['bucket', 'kind', 'limit', 'ref', 'replyKey', 'side'],
});
const fail = code => { throw Object.assign(new Error(code), { code }); };

/** A strictly shaped request, or throws invalid_lookup. Extra or missing fields are refused (nothing can ride along). */
export function parseLookup(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !LOOKUP_KINDS.includes(payload.kind)) fail('invalid_lookup');
  if (Object.keys(payload).sort().join(',') !== KEYS[payload.kind].join(',')) fail('invalid_lookup');
  if (!['source', 'target'].includes(payload.side)) fail('invalid_lookup');
  if (typeof payload.replyKey !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(payload.replyKey)) fail('invalid_lookup');
  const base = { kind: payload.kind, side: payload.side, replyKey: payload.replyKey };
  if (payload.kind === 'sizes') {
    const refs = sizeRefsFrom(payload.refs);
    if (!refs) fail('invalid_lookup');
    return { ...base, refs };
  }
  if (typeof payload.ref !== 'string' || !REF_RE.test(payload.ref)) fail('invalid_lookup');
  if (payload.kind !== 'bucketFiles') return { ...base, ref: payload.ref };
  const bucket = bucketRefFrom(payload.bucket);
  if (!bucket || !Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 500) fail('invalid_lookup');
  return { ...base, ref: payload.ref, bucket, limit: payload.limit };
}

/**
 * Answers one parsed request. `knownRefs` is the set of project ids this side's sign-in listed; anything else is
 * refused with not_in_signin before any call. Returns a plain object (never a thrown Supabase message): failures are
 * `{ ok:false, error:<fixed word> }`.
 */
export async function answerLookup(request, { token, knownRefs, fetchImpl = globalThis.fetch }) {
  const refs = request.kind === 'sizes' ? request.refs : [request.ref];
  if (!(knownRefs instanceof Set) || knownRefs.size === 0) return { kind: request.kind, ok: false, error: 'projects_unknown' };
  if (!refs.every(r => knownRefs.has(r))) return { kind: request.kind, ok: false, error: 'not_in_signin' };
  if (typeof token !== 'string' || !token) return { kind: request.kind, ok: false, error: 'token_rejected' };
  const run = args => runReadOnly({ ...args, fetchImpl });
  if (request.kind === 'sizes') {
    const sizes = await sizeProjects({ token, refs, size: ({ token: t, ref }) => sizeProject({ token: t, ref, run, fetchDisk: args => fetchProjectDisk({ ...args, fetchImpl }) }) });
    return { kind: 'sizes', ok: true, sizes };
  }
  if (request.kind === 'features') return { kind: 'features', ref: request.ref, ...(await detectProjectFeatures({ token, ref: request.ref, run })) };
  if (request.kind === 'inventory') {
    const found = await fetchProjectInventory({ token, ref: request.ref, run });
    return found.ok ? { kind: 'inventory', ok: true, ref: request.ref, inventory: found.inventory } : { kind: 'inventory', ok: false, ref: request.ref, error: found.error };
  }
  const found = await fetchBucketFiles({ token, ref: request.ref, bucket: request.bucket, limit: request.limit, run });
  return found.ok
    ? { kind: 'bucketFiles', ok: true, ref: request.ref, bucket: found.bucket, total: found.total, files: found.files }
    : { kind: 'bucketFiles', ok: false, ref: request.ref, bucket: request.bucket, error: found.error };
}
