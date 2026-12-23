/**
 * Full project copy: access check + "what cannot be copied" checklist (docs/FULL-PROJECT-COPY-PLAN.md).
 * Shared by the copier (builds the report) and the browser (shows it, builds the acknowledgement). No network here.
 *
 * Inside the attested copier, with the customer's tokens, the copier checks it can reach both projects' Edge
 * Functions and secrets, reads the source's secret NAMES (values are never readable), and seals this report to the
 * customer's browser tab. The customer ticks every item; the browser seals the acknowledgement back. The copier
 * writes nothing before a complete acknowledgement arrives. When the table picker is also on, the picker's inventory
 * rides inside the report and its selection inside the acknowledgement.
 */
import { parseSelection } from './copy-selection.js';
import { INVENTORY_VERSION, parseInventory } from './object-picker.js';

const fail = code => { throw Object.assign(new Error(code), { code }); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keysAre = (value, keys) => isObject(value) && Object.keys(value).sort().join(',') === [...keys].sort().join(',');

export const CONFIRM_KIND = 'pb-confirm';
export const ACK_KIND = 'pb-ack';
export const CONFIRM_VERSION = 1;
export const SECRET_PLACEHOLDER = 'PORTABASE-PLACEHOLDER-REPLACE-ME';
export const MAX_SECRET_NAMES = 500;
const SECRET_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
const REF_RE = /^[a-z0-9]{20}$/;
const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : null);

/** Things no copy can carry, in every checklist, with where to redo them in the new project. */
export const NOT_COPIED = Object.freeze([
  // What a copy DOES carry (settings, cron jobs, triggers, policies, webhooks) is not listed here. This is only what nobody can copy: a secret
  // Supabase never gives out, a key the new project makes for itself, DNS, or something that costs money and so is the customer's choice.
  { id: 'auth_providers', label: 'Sign-in provider client secrets (Google, GitHub…): the provider settings are copied, the secrets cannot be', where: 'Authentication → Sign In / Providers' },
  { id: 'smtp', label: 'Email (SMTP) password: the sender settings are copied, the password cannot be', where: 'Authentication → Emails → SMTP Settings' },
  { id: 'app_keys', label: 'Your app must switch to the new project\'s URL and API keys, and signed-in users must sign in again', where: 'Project Settings → API Keys' },
  { id: 'webhooks', label: 'Webhooks at outside services (e.g. Stripe) must point to the new function URLs', where: 'The outside service\'s dashboard' },
  { id: 'role_passwords', label: 'Passwords of your own database roles: the roles are copied, their passwords cannot be', where: 'Database → Roles' },
  { id: 'vault', label: 'Vault secret values: standard dumps do not re-encrypt them across projects — re-enter on destination', where: 'Database → Vault' },
  { id: 'domains', label: 'Custom domain or vanity subdomain: DNS is yours to point at the new project', where: 'Project Settings → Custom Domains' },
  { id: 'billing_addons', label: 'Compute size, extra disk, backups (point-in-time recovery), the IPv4 add-on and read replicas: they cost money, so you choose them', where: 'Project Settings → Compute and Disk, Add-ons, Infrastructure' },
]);

/**
 * The words the customer types before a destination that already holds something is cleared (owner rule 2026-11-23):
 * "allow override space" and then the destination's project ID.
 */
export const overridePhrase = targetRef => `allow override space ${targetRef}`;
/** What was typed, compared loosely on case and spacing only. */
export const normalizeOverride = text => (typeof text === 'string' ? text.trim().toLowerCase().replace(/\s+/g, ' ') : '');
export const overrideMatches = (text, targetRef) => REF_RE.test(targetRef || '') && normalizeOverride(text) === overridePhrase(targetRef);

const NAME_OK = v => typeof v === 'string' && v.length >= 1 && v.length <= 300 && !/[\u0000-\u001f\u007f]/.test(v);
const numOrNull = v => v === null || (typeof v === 'number' && Number.isFinite(v) && v >= 0);
const boolOrNull = v => v === null || typeof v === 'boolean';
const HOLD_KEYS = ['tables', 'users', 'buckets', 'files'];
const DISK_KEYS = ['sizeGb', 'freeGb', 'autoGrow', 'sourceGb', 'fits'];

/**
 * What the copier read in the destination before anything is written (read-only): how much it holds, the first two
 * table names and the first two file names as a reminder of which project this is, the disk, and whether the source fits.
 *   holds:  { tables, users, buckets, files }  counts, null when unreadable
 *   disk:   { sizeGb, freeGb, autoGrow, sourceGb, fits }  null = could not be read; fits false = it will not fit
 *   overrideNeeded: the destination is not empty, so the typed words are required
 */
export function parseDestination(value) {
  // earlierCopy (optional: older copiers do not send it): the destination is labelled as a PortaBase.dev copy of this same source.
  if (!keysAre(value, ['holds', 'firstTables', 'firstObjects', 'disk', 'overrideNeeded', ...(value && 'earlierCopy' in value ? ['earlierCopy'] : [])])) fail('invalid_confirm');
  if (value.earlierCopy !== undefined && typeof value.earlierCopy !== 'boolean') fail('invalid_confirm');
  if (value.earlierCopy && value.overrideNeeded) fail('invalid_confirm');
  if (!keysAre(value.holds, HOLD_KEYS) || HOLD_KEYS.some(k => value.holds[k] !== null && count(value.holds[k]) === null)) fail('invalid_confirm');
  for (const list of [value.firstTables, value.firstObjects]) if (!Array.isArray(list) || list.length > 2 || !list.every(NAME_OK)) fail('invalid_confirm');
  const d = value.disk;
  if (!keysAre(d, DISK_KEYS) || !numOrNull(d.sizeGb) || !numOrNull(d.freeGb) || !numOrNull(d.sourceGb) || !boolOrNull(d.autoGrow) || !boolOrNull(d.fits)) fail('invalid_confirm');
  if (typeof value.overrideNeeded !== 'boolean') fail('invalid_confirm');
  return value;
}

/** The report the copier seals to the browser. `inventory` only when the table picker is on. */
export function buildConfirm({ sourceRef, targetRef, functions, targetFunctions, secretNames, inventory = null, overwriteNeeded = false, destination = null }) {
  const names = [...new Set(secretNames)].sort();
  const report = { kind: CONFIRM_KIND, v: CONFIRM_VERSION, sourceRef, targetRef, functions, targetFunctions,
    secrets: names.slice(0, MAX_SECRET_NAMES), secretsTruncated: names.length > MAX_SECRET_NAMES, inventory,
    // The destination already holds an earlier PortaBase.dev copy of this source and the customer did not say so up front:
    // they are asked here, inside the sealed window, before anything is written.
    ...(overwriteNeeded ? { overwriteNeeded: true } : {}),
    ...(destination ? { destination } : {}) };
  return parseConfirm(report, { sourceRef, targetRef });
}

/** Strict check on arrival (browser) and before sending (copier). */
export function parseConfirm(value, { sourceRef = null, targetRef = null } = {}) {
  const REPORT_KEYS = ['kind', 'v', 'sourceRef', 'targetRef', 'functions', 'targetFunctions', 'secrets', 'secretsTruncated', 'inventory'];
  const OPTIONAL = ['overwriteNeeded', 'destination'];
  if (!isObject(value) || !keysAre(value, [...REPORT_KEYS, ...OPTIONAL.filter(k => k in value)])
    || value.kind !== CONFIRM_KIND || value.v !== CONFIRM_VERSION) fail('invalid_confirm');
  if (value.overwriteNeeded !== undefined && value.overwriteNeeded !== true) fail('invalid_confirm');
  if (value.destination !== undefined) parseDestination(value.destination);
  // One question, not two: the typed words replace the older tick box.
  if (value.destination?.overrideNeeded && value.overwriteNeeded) fail('invalid_confirm');
  if (!REF_RE.test(value.sourceRef) || !REF_RE.test(value.targetRef) || value.sourceRef === value.targetRef) fail('invalid_confirm');
  if ((sourceRef && value.sourceRef !== sourceRef) || (targetRef && value.targetRef !== targetRef)) fail('invalid_confirm');
  if (count(value.functions) === null || count(value.targetFunctions) === null || typeof value.secretsTruncated !== 'boolean') fail('invalid_confirm');
  if (!Array.isArray(value.secrets) || value.secrets.length > MAX_SECRET_NAMES || value.secrets.some(n => typeof n !== 'string' || !SECRET_NAME_RE.test(n))
    || new Set(value.secrets).size !== value.secrets.length) fail('invalid_confirm');
  const inventory = value.inventory === null ? null : parseInventory(value.inventory, { sourceRef: value.sourceRef });
  return { ...value, inventory };
}

/** Every item the customer must tick: one per secret, then the fixed ones. */
export function checklistItems(confirm) {
  return [...confirm.secrets.map(name => ({ id: `secret:${name}`, label: name, secret: true })),
    ...NOT_COPIED.map(item => ({ id: item.id, label: item.label, where: item.where, secret: false }))];
}

/** The acknowledgement the browser seals back: every item ticked, the overall statement, and the picker's choice. */
export function buildAck(confirm, ticked, { understood, selection = null, allowOverwrite = false, override = '' }) {
  const ids = checklistItems(confirm).map(item => item.id);
  if (understood !== true || !ids.every(id => ticked.has(id))) fail('checklist_incomplete');
  if (confirm.overwriteNeeded === true && allowOverwrite !== true) fail('overwrite_not_confirmed');
  const typed = confirm.destination?.overrideNeeded === true;
  if (typed && !overrideMatches(override, confirm.targetRef)) fail('override_not_confirmed');
  if (selection !== null) parseSelection(selection);
  return { kind: ACK_KIND, v: CONFIRM_VERSION, acknowledged: ids, understood: true, selection, ...(confirm.overwriteNeeded === true ? { allowOverwrite: true } : {}),
    ...(typed ? { override: overridePhrase(confirm.targetRef) } : {}) };
}

/** The copier's check: the acknowledgement covers exactly every item of the report it sent. */
export function parseAck(value, confirm) {
  const asked = confirm.overwriteNeeded === true;
  const typed = confirm.destination?.overrideNeeded === true;
  const ACK_KEYS = ['kind', 'v', 'acknowledged', 'understood', 'selection'];
  if (!keysAre(value, [...ACK_KEYS, ...(asked ? ['allowOverwrite'] : []), ...(typed ? ['override'] : [])]) || value.kind !== ACK_KIND || value.v !== CONFIRM_VERSION) fail('invalid_ack');
  // Asked to update an earlier copy and not confirmed: the copier stops before writing anything.
  if (asked && value.allowOverwrite !== true) fail('target_not_blank');
  // The destination holds something and the exact words with this destination's ID did not arrive: nothing is cleared, nothing is written.
  if (typed && !overrideMatches(value.override, confirm.targetRef)) fail('override_not_confirmed');
  const want = checklistItems(confirm).map(item => item.id);
  if (value.understood !== true || !Array.isArray(value.acknowledged) || value.acknowledged.length !== want.length
    || want.some((id, i) => value.acknowledged[i] !== id)) fail('checklist_incomplete');
  if (value.selection !== null && confirm.inventory === null) fail('invalid_ack');
  if (value.selection === null) return { selection: null, parsed: parseSelection(undefined), allowOverwrite: asked, override: typed };
  let parsed;
  try { parsed = parseSelection(value.selection); } catch { fail('invalid_ack'); }
  return { selection: value.selection, parsed, allowOverwrite: asked, override: typed };
}

export { INVENTORY_VERSION };
