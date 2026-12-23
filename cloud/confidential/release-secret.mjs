/**
 * Optional: release engine credentials (source DB, vault) only to an attested workload.
 * Attestation token -> STS (Workload Identity Federation) -> optional SA
 * impersonation -> Secret Manager access. The capsule passphrase never uses
 * this path; it arrives over the attested sealed session (enclave-main.mjs).
 * Released values stay in memory and are never logged or returned in errors.
 */

const STS_URL = 'https://sts.googleapis.com/v1/token';
const SCOPE = 'https://www.googleapis.com/auth/cloud-platform';
const PROVIDER_RE = /^\/\/iam\.googleapis\.com\/projects\/[0-9]+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]{4,32}\/providers\/[a-z0-9-]{4,32}$/;
const SECRET_VERSION_RE = /^projects\/[^/]+\/secrets\/[A-Za-z0-9_-]{1,255}\/versions\/(latest|[0-9]+)$/;
const SA_RE = /^[a-z0-9-]{6,30}@[a-z0-9-]+\.iam\.gserviceaccount\.com$/;

// Never echo response bodies: they can contain token or secret material.
const fail = (code, status) => { throw Object.assign(new Error(status ? `${code}: HTTP ${status}` : code), { code }); };

export function workloadProviderAudience({ projectNumber, pool, provider }) {
  const audience = `//iam.googleapis.com/projects/${projectNumber}/locations/global/workloadIdentityPools/${pool}/providers/${provider}`;
  if (!PROVIDER_RE.test(audience)) fail('invalid_workload_provider');
  return audience;
}

async function postJson(fetchImpl, url, body, { token, code }) {
  const response = await fetchImpl(url, {
    method: 'POST', redirect: 'error',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  if (!response.ok) fail(code, response.status);
  return response.json();
}

export async function exchangeAttestationToken(attestationToken, providerAudience, { fetchImpl = globalThis.fetch } = {}) {
  if (!PROVIDER_RE.test(providerAudience || '')) fail('invalid_workload_provider');
  const data = await postJson(fetchImpl, STS_URL, {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    audience: providerAudience,
    scope: SCOPE,
    requested_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    subject_token: attestationToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  }, { code: 'sts_exchange_failed' });
  if (typeof data.access_token !== 'string') fail('sts_exchange_failed');
  return data.access_token;
}

export async function impersonateServiceAccount(federatedToken, serviceAccount, { fetchImpl = globalThis.fetch } = {}) {
  if (!SA_RE.test(serviceAccount || '')) fail('invalid_service_account');
  const data = await postJson(fetchImpl,
    `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${serviceAccount}:generateAccessToken`,
    { scope: [SCOPE], lifetime: '600s' }, { token: federatedToken, code: 'impersonation_failed' });
  if (typeof data.accessToken !== 'string') fail('impersonation_failed');
  return data.accessToken;
}

export async function accessSecretVersion(accessToken, secretVersion, { fetchImpl = globalThis.fetch } = {}) {
  if (!SECRET_VERSION_RE.test(secretVersion || '')) fail('invalid_secret_version');
  const response = await fetchImpl(`https://secretmanager.googleapis.com/v1/${secretVersion}:access`, {
    redirect: 'error', headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) fail('secret_access_failed', response.status);
  const data = await response.json();
  if (typeof data?.payload?.data !== 'string') fail('secret_access_failed');
  return Buffer.from(data.payload.data, 'base64').toString('utf8');
}

/** Federated (optionally impersonated) access token for an attested workload. */
export async function attestedAccessToken(attestationToken, release, { fetchImpl = globalThis.fetch } = {}) {
  const federated = await exchangeAttestationToken(attestationToken, workloadProviderAudience(release), { fetchImpl });
  return release.serviceAccount ? impersonateServiceAccount(federated, release.serviceAccount, { fetchImpl }) : federated;
}

export const SECRET_VERSION_PATTERN = SECRET_VERSION_RE;
