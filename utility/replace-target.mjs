/**
 * `standbyaccount restore --replace-target`: put a capsule onto a project that already has data.
 *
 * Default is an EXACT COPY: the destination's application schemas, Auth rows, Storage objects/buckets and Edge Functions
 * that are not in the capsule are removed, so the result equals the capsule. `--keep-extra` instead leaves Storage
 * objects, buckets and functions that only the destination has, and drops only the schemas the capsule itself fills.
 * Auth rows are always replaced (restored rows would collide with existing ones).
 *
 * Unlike --overwrite-target this needs no rollback capsule or drill proof; the guards are: the exact project ID typed,
 * never the capsule's source project, a complete unfiltered capsule, and a printed list of what will be deleted.
 * The database part uses the runner's clean script (cloud/runner/clean-target.mjs) in the same transaction as the
 * restore, so a database failure changes nothing. Extras in Storage and Functions are removed right after the database
 * restore succeeds, before Storage and Functions are restored.
 */
const full = manifest => manifest.status === 'COMPLETE'
  && ['database', 'auth', 'storage', 'functions'].every(layer => manifest.contents?.[layer]?.complete === true && !manifest.contents[layer].limited);

export function validateReplace({ sourceRef, targetRef, confirmation, restorePlan, capture }) {
  if (!targetRef) throw new Error('--replace-target needs the destination project ID (PORTABASE_TARGET_PROJECT_REF).');
  if (sourceRef === targetRef) throw new Error('Replace can never target the capsule\'s source project.');
  if (confirmation !== targetRef) throw new Error('--confirm-overwrite must exactly match the destination project ID.');
  if (restorePlan || !full(capture)) throw new Error('Replace requires a complete, unfiltered capsule.');
  return true;
}

/** Objects and buckets the destination has that the capsule does not. `capsuleBuckets` = storage manifest buckets. */
export function storageExtras({ capsuleBuckets, targetBuckets }) {
  const capsule = new Map(capsuleBuckets.map(bucket => [bucket.id, new Set((bucket.objects || []).map(object => object.name))]));
  const extraObjects = [];
  const extraBuckets = [];
  for (const bucket of targetBuckets) {
    const names = capsule.get(bucket.id);
    if (!names) { extraBuckets.push(bucket.id); continue; }
    for (const name of bucket.objects || []) if (!names.has(name)) extraObjects.push({ bucket: bucket.id, name });
  }
  return { extraObjects, extraBuckets };
}

export function functionExtras({ capsuleNames, targetSlugs }) {
  const wanted = new Set(capsuleNames);
  return targetSlugs.filter(slug => !wanted.has(slug));
}
