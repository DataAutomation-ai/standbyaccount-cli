/**
 * Self-hosted Supabase as a destination: the customer's own server on AWS, Hetzner or DigitalOcean (owner 2026-12-27: these three only).
 * Pure data and checks, shared by the browser and the runner. The cloud credential is sealed in the browser to the runner, used there to
 * create ONE server and its firewall, and forgotten. It is never sent to StandbyAccount.com's servers, saved, or put in an error text.
 */
export const SELF_HOST_PROVIDERS = Object.freeze({
  aws: Object.freeze({
    name: 'AWS', regionLabel: 'Region', keyWords: 'AWS permission',
    regions: Object.freeze(['us-east-1', 'us-east-2', 'us-west-2', 'eu-central-1', 'eu-west-1', 'eu-west-2', 'ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1']),
    help: 'You give your runner two permissions: one that builds this server and ends after an hour, and one that only keeps it in sync. No access key is made or shared.',
  }),
  hetzner: Object.freeze({
    name: 'Hetzner', regionLabel: 'Location', keyWords: 'API token',
    regions: Object.freeze(['fsn1', 'nbg1', 'hel1', 'ash', 'hil', 'sin']),
    help: 'In the Hetzner Console, open your project, then Security, then API tokens. Create a token with Read & Write. Delete the token after the copy.',
  }),
  digitalocean: Object.freeze({
    name: 'DigitalOcean', regionLabel: 'Region', keyWords: 'Personal access token',
    regions: Object.freeze(['nyc1', 'nyc3', 'sfo3', 'tor1', 'lon1', 'ams3', 'fra1', 'sgp1', 'blr1', 'syd1']),
    help: 'In DigitalOcean, open API, then Tokens. Generate a token with Full Access and a short expiry. Delete the token after the copy.',
  }),
});
export const SELF_HOST_PROVIDER_IDS = Object.freeze(Object.keys(SELF_HOST_PROVIDERS));
/** First release: one project up to this much data (database plus files). */
export const SELF_HOST_MAX_GB = 25;
export const SELF_HOST_PRICE_LIMITS = Object.freeze([50, 100, 150, 250]);
export const SELF_HOST_REF_RE = /^[a-z]{20}$/;
export const SELF_HOST_TERMS_VERSION = '2026-12-27';
export const SELF_HOST_TERMS = 'This server is mine. My cloud provider bills me for it until I delete it. I am responsible for its security, updates and backups. StandbyAccount.com does not host, monitor or guarantee the local copy.';

/**
 * AWS without an access key (owner 2026-12-30): the customer runs our template once and types their account number. The template creates
 * two roles named after the new server, usable only by the runner fleet and only with the code made in the customer's browser:
 *   setup  StandbyAccountRunner-<server>  one time: builds the server for the first copy; AWS refuses it after an hour
 *   sync   StandbyAccountSync-<server>    ongoing: opens the runner's restricted login on that one server, nothing else
 */
export const SELF_HOST_AWS_RUNNER_ROLE = 'arn:aws:iam::899867382621:role/pb-nitro-parent';
export const SELF_HOST_AWS_ROLE_PREFIX = 'StandbyAccountRunner-';
export const SELF_HOST_AWS_SYNC_ROLE_PREFIX = 'StandbyAccountSync-';
export const SELF_HOST_AWS_SETUP_SECONDS = 3600;
/**
 * Where AWS reads the template from. AWS accepts only an https address in Amazon S3 here. Empty until the owner publishes
 * public/self-host/aws-runner-role.yaml to a bucket; while it is empty the AWS choice says so and cannot be used.
 */
export const SELF_HOST_AWS_TEMPLATE_URL = '';
const AWS_TEMPLATE_URL_RE = /^https:\/\/[a-z0-9.-]{3,63}\.s3\.[a-z0-9-]+\.amazonaws\.com\/[A-Za-z0-9._\/-]{1,200}$/;
const AWS_ROLE_RE = /^arn:aws:iam::(\d{12}):role\/StandbyAccountRunner-([a-z]{20})$/;
const AWS_SYNC_ROLE_RE = /^arn:aws:iam::(\d{12}):role\/StandbyAccountSync-([a-z]{20})$/;
const AWS_ACCOUNT_RE = /^\d{12}$/;
const AWS_TIME_RE = /^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const AWS_EXTERNAL_ID_RE = /^[A-Za-z0-9]{32}$/;

/** The two role names for one server, as the customer sees them. */
export const awsRoleNames = ref => ({ setup: `${SELF_HOST_AWS_ROLE_PREFIX}${ref}`, sync: `${SELF_HOST_AWS_SYNC_ROLE_PREFIX}${ref}` });
/** The ongoing role made beside a setup role: same account, same server. Null when it is not one of ours. */
export function awsSyncRoleFor(setupRoleArn) {
  const m = AWS_ROLE_RE.exec(setupRoleArn || '');
  return m ? `arn:aws:iam::${m[1]}:role/${SELF_HOST_AWS_SYNC_ROLE_PREFIX}${m[2]}` : null;
}
/** A sync role of our template; with `ref`, only that server's. */
export function isAwsSyncRole(arn, ref = null) {
  const m = AWS_SYNC_ROLE_RE.exec(arn || '');
  return Boolean(m) && (ref === null || m[2] === ref);
}
export const isAwsExternalId = value => AWS_EXTERNAL_ID_RE.test(value || '');
/** When the setup role stops working: an hour from the moment the customer opens AWS. */
export const awsSetupEndsAt = (now = Date.now()) => new Date(now + SELF_HOST_AWS_SETUP_SECONDS * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

/** The one-time code that proves a request for the role comes from this customer's own copy. 32 letters and numbers, made in the browser. */
export function newAwsExternalId(random = n => globalThis.crypto.getRandomValues(new Uint8Array(n))) {
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  while (out.length < 32) for (const b of random(48)) if (b < 248 && out.length < 32) out += letters[b % 62]; // 248 = 4 * 62: no bias
  return out;
}

/** What the customer types: their 12-digit AWS account number. The setup role's full address works too. Null when it is neither. */
export function awsRoleFromPaste(pasted, ref) {
  const text = typeof pasted === 'string' ? pasted.trim() : '', digits = text.replace(/[\s-]/g, '');
  if (AWS_ACCOUNT_RE.test(digits) && SELF_HOST_REF_RE.test(ref)) return `arn:aws:iam::${digits}:role/${SELF_HOST_AWS_ROLE_PREFIX}${ref}`;
  const m = AWS_ROLE_RE.exec(text);
  return m && m[2] === ref ? text : null;
}

/**
 * The address that opens AWS with our template loaded and every field filled in, so the customer only ticks one box and presses Create.
 * Null when the template is not published yet or anything is malformed.
 */
export function awsLaunchUrl({ region, ref, externalId, setupEndsAt = awsSetupEndsAt(), templateUrl = SELF_HOST_AWS_TEMPLATE_URL }) {
  if (!AWS_TEMPLATE_URL_RE.test(templateUrl) || !SELF_HOST_PROVIDERS.aws.regions.includes(region) || !SELF_HOST_REF_RE.test(ref) || !AWS_EXTERNAL_ID_RE.test(externalId) || !AWS_TIME_RE.test(setupEndsAt)) return null;
  const q = new URLSearchParams({ templateURL: templateUrl, stackName: `standbyaccount-permission-${ref}`, param_ServerId: ref, param_ExternalId: externalId, param_SetupEndsAt: setupEndsAt });
  return `https://${region}.console.aws.amazon.com/cloudformation/home?region=${region}#/stacks/quickcreate?${q}`;
}

const AWS_ID_RE = /^AKIA[A-Z0-9]{16}$/;
const AWS_SECRET_RE = /^[A-Za-z0-9+/]{40}$/;
const HETZNER_RE = /^[A-Za-z0-9]{64}$/;
const DO_RE = /^dop_v1_[a-f0-9]{64}$/;

/** Strict: exactly the known fields. Returns { ok, value } or { ok: false, field, error }; no error ever contains what was typed. */
export function checkSelfHost(raw) {
  const no = (field, error) => ({ ok: false, field, error });
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return no('provider', 'Choose AWS, Hetzner or DigitalOcean.');
  const p = Object.hasOwn(SELF_HOST_PROVIDERS, raw.provider) ? SELF_HOST_PROVIDERS[raw.provider] : null;
  if (!p) return no('provider', 'Choose AWS, Hetzner or DigitalOcean.');
  const byRole = raw.provider === 'aws' && (raw.roleArn !== undefined || raw.externalId !== undefined);
  const secretKeys = byRole ? ['roleArn', 'externalId'] : raw.provider === 'aws' ? ['accessKeyId', 'secretAccessKey'] : ['token'];
  if (Object.keys(raw).some(k => !['provider', 'region', 'ref', 'maxMonthlyUsd', 'termsVersion', ...secretKeys].includes(k))) return no('provider', 'Unknown field.');
  if (!p.regions.includes(raw.region)) return no('region', `Choose a ${p.regionLabel.toLowerCase()}.`);
  if (typeof raw.ref !== 'string' || !SELF_HOST_REF_RE.test(raw.ref)) return no('ref', 'The server ID is not valid.');
  if (!SELF_HOST_PRICE_LIMITS.includes(raw.maxMonthlyUsd)) return no('maxMonthlyUsd', 'Choose the most you agree to pay per month.');
  if (raw.termsVersion !== SELF_HOST_TERMS_VERSION) return no('termsVersion', 'Please agree to the responsibility statement.');
  const text = k => (typeof raw[k] === 'string' ? raw[k].trim() : '');
  const base = { provider: raw.provider, region: raw.region, ref: raw.ref, maxMonthlyUsd: raw.maxMonthlyUsd, termsVersion: raw.termsVersion };
  if (byRole) {
    if (awsRoleFromPaste(text('roleArn'), raw.ref) !== text('roleArn') || !AWS_ROLE_RE.test(text('roleArn'))) return no('roleArn', 'Type your 12-digit AWS account number.');
    if (!AWS_EXTERNAL_ID_RE.test(text('externalId'))) return no('externalId', 'The one-time code is not valid. Close this window and start again.');
    return { ok: true, value: { ...base, roleArn: text('roleArn'), externalId: text('externalId') } };
  }
  if (raw.provider === 'aws') {
    if (!AWS_ID_RE.test(text('accessKeyId'))) return no('accessKeyId', 'The access key ID starts with AKIA and has 20 characters.');
    if (!AWS_SECRET_RE.test(text('secretAccessKey'))) return no('secretAccessKey', 'The secret access key has 40 characters.');
    return { ok: true, value: { ...base, accessKeyId: text('accessKeyId'), secretAccessKey: text('secretAccessKey') } };
  }
  if (!(raw.provider === 'hetzner' ? HETZNER_RE : DO_RE).test(text('token'))) return no('token', raw.provider === 'hetzner' ? 'The Hetzner token has 64 letters and numbers.' : 'The DigitalOcean token starts with dop_v1_.');
  return { ok: true, value: { ...base, token: text('token') } };
}

/** A fresh 20-letter ID for the new server. Made in the browser so the server lock, history and overwrite rules see an ordinary project ID. */
export function newSelfHostRef(random = n => globalThis.crypto.getRandomValues(new Uint8Array(n))) {
  let out = '';
  while (out.length < 20) for (const b of random(32)) if (b < 234 && out.length < 20) out += String.fromCharCode(97 + (b % 26)); // 234 = 9 * 26: no bias
  return out;
}

export const selfHostServerName = ref => `standby-${ref}`;

/** Only AWS with roles can be kept in sync from the page: its login comes from the customer's sync role each time, so no key is kept. */
export const selfHostCanSync = selfHost => Boolean(selfHost && awsSyncRoleFor(selfHost.roleArn));

/**
 * The sealed package for a new server, made from the ordinary one: everything about signing in to, replacing or scheduling an existing
 * destination is taken out (the runner refuses a package that has both), and the server settings go in. The consent to keep syncing stays
 * only where the server can be synced later (selfHostCanSync).
 */
export function sealForSelfHost(box, selfHost) {
  const { target, confirm, secretValues, keepSignIn, scrubTarget, allowOverwrite, onlyChanged, ...rest } = box;
  return { ...rest, ...(keepSignIn === true && selfHostCanSync(selfHost) ? { keepSignIn: true } : {}), targetRef: selfHost.ref, selfHost };
}
