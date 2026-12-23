/**
 * Cloud Storage OAuth & OIDC Web Identity Federation for Portabase Runner.
 *
 * Implements:
 *   - Google Drive OAuth2 (PKCE + Refresh Token)
 *   - Dropbox OAuth2 (PKCE + Refresh Token)
 *   - AWS S3 OIDC Web Identity Federation (AssumeRoleWithWebIdentity via Google Cloud OIDC / Web Identity)
 *   - 1-Click AWS CloudFormation Quick-Create URL generator for zero-IAM-key S3 backup custody
 */

export const GOOGLE_DRIVE_OAUTH_AUTHORIZE_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_DRIVE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const DEFAULT_GOOGLE_DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';

export const DROPBOX_OAUTH_AUTHORIZE_URL = 'https://www.dropbox.com/oauth2/authorize';
export const DROPBOX_OAUTH_TOKEN_URL = 'https://api.dropboxapi.com/oauth2/token';

export const ONEDRIVE_OAUTH_AUTHORIZE_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize';
export const ONEDRIVE_OAUTH_TOKEN_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
export const DEFAULT_ONEDRIVE_SCOPE = 'Files.ReadWrite.AppFolder offline_access User.Read';

export const BOX_OAUTH_AUTHORIZE_URL = 'https://account.box.com/api/oauth2/authorize';
export const BOX_OAUTH_TOKEN_URL = 'https://api.box.com/oauth2/token';

export const AWS_STS_URL = 'https://sts.amazonaws.com/';

/** Top 4 OAuth-capable cloud storage providers supported inside the confidential runner. */
export const RUNNER_OAUTH_STORAGE_PROVIDERS = Object.freeze(['dropbox', 'google-drive', 'onedrive', 'box']);

const fail = (code, message, status = 400) => {
  throw Object.assign(new Error(message || code), { code, status });
};

/* ─────────────────────────────────────────────────────────────
   GOOGLE DRIVE OAUTH (PKCE + REFRESH TOKEN)
───────────────────────────────────────────────────────────── */

/**
 * Builds the Google Drive OAuth authorization URL using PKCE.
 *
 * @param {object} params
 * @param {string} params.clientId - Google OAuth 2.0 Client ID
 * @param {string} params.redirectUri - OAuth redirect callback URI
 * @param {string} params.codeChallenge - S256 code challenge
 * @param {string} [params.state] - State parameter for CSRF mitigation
 * @param {string} [params.scope] - Scopes (defaults to drive.file)
 * @param {string} [params.loginHint] - Optional user email hint
 * @param {string} [params.authorizeUrl] - Custom authorize URL override
 * @returns {string} Complete authorize URL
 */
export function buildGoogleDriveAuthorizeUrl({
  clientId,
  redirectUri,
  codeChallenge,
  state = null,
  scope = DEFAULT_GOOGLE_DRIVE_SCOPE,
  loginHint = null,
  authorizeUrl = GOOGLE_DRIVE_OAUTH_AUTHORIZE_URL,
}) {
  if (!clientId || typeof clientId !== 'string') fail('invalid_client_id', 'clientId is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('invalid_redirect_uri', 'redirectUri is required');
  if (!codeChallenge || typeof codeChallenge !== 'string') fail('invalid_code_challenge', 'codeChallenge is required');

  const url = new URL(authorizeUrl);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('access_type', 'offline');
  url.searchParams.set('prompt', 'consent');
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (scope) url.searchParams.set('scope', scope);
  if (state) url.searchParams.set('state', state);
  if (loginHint) url.searchParams.set('login_hint', loginHint);

  return url.toString();
}

/**
 * Exchanges Google Drive OAuth authorization code for access & refresh tokens.
 *
 * @param {object} params
 * @param {string} params.code - Authorization code
 * @param {string} params.codeVerifier - PKCE code verifier
 * @param {string} params.redirectUri - Redirect URI used in the authorize request
 * @param {string} [params.clientId] - OAuth Client ID
 * @param {string} [params.clientSecret] - OAuth Client Secret (optional for public PKCE clients)
 * @param {string} [params.tokenUrl] - Token endpoint URL override
 * @param {typeof fetch} [params.fetchImpl] - Fetch implementation
 * @returns {Promise<{ accessToken: string, refreshToken: string, expiresIn: number, tokenType: string, scope: string, expiresAt: number|null }>}
 */
export async function exchangeGoogleDriveOAuthCode({
  code,
  codeVerifier,
  redirectUri,
  clientId = process.env.GOOGLE_CLIENT_ID || process.env.GOOGLE_DRIVE_CLIENT_ID,
  clientSecret = process.env.GOOGLE_CLIENT_SECRET,
  tokenUrl = GOOGLE_DRIVE_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!code || typeof code !== 'string') fail('missing_code', 'OAuth code is required');
  if (!codeVerifier || typeof codeVerifier !== 'string') fail('missing_code_verifier', 'PKCE codeVerifier is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('missing_redirect_uri', 'redirectUri is required');

  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Google OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    fail('invalid_token_response', 'Google token endpoint returned non-JSON response', response.status);
  }

  if (!response.ok) {
    const code = data?.error || 'oauth_exchange_failed';
    const message = data?.error_description || data?.message || `Google Drive OAuth exchange failed (${response.status})`;
    fail(code, message, response.status);
  }

  const accessToken = data.access_token;
  const refreshToken = data.refresh_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  const tokenType = data.token_type || 'Bearer';
  const scope = data.scope || DEFAULT_GOOGLE_DRIVE_SCOPE;
  const expiresAt = expiresIn > 0 ? Date.now() + expiresIn * 1000 : null;

  if (!accessToken) fail('invalid_token_response', 'Google token response missing access_token');

  return {
    accessToken,
    refreshToken: refreshToken || null,
    expiresIn,
    tokenType,
    scope,
    expiresAt,
  };
}

/**
 * Refreshes an expired Google Drive access token using the stored refresh token.
 *
 * @param {object} params
 * @param {string} params.refreshToken - Google Drive refresh token
 * @param {string} [params.clientId] - OAuth Client ID
 * @param {string} [params.clientSecret] - OAuth Client Secret
 * @param {string} [params.tokenUrl] - Token endpoint URL override
 * @param {typeof fetch} [params.fetchImpl] - Fetch implementation
 * @returns {Promise<{ accessToken: string, refreshToken: string, expiresIn: number, tokenType: string, expiresAt: number|null }>}
 */
export async function refreshGoogleDriveOAuthToken({
  refreshToken,
  clientId = process.env.GOOGLE_CLIENT_ID || process.env.GOOGLE_DRIVE_CLIENT_ID,
  clientSecret = process.env.GOOGLE_CLIENT_SECRET,
  tokenUrl = GOOGLE_DRIVE_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!refreshToken || typeof refreshToken !== 'string') {
    fail('missing_refresh_token', 'refreshToken is required');
  }

  const params = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Google OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    fail('invalid_token_response', 'Google token endpoint returned non-JSON response', response.status);
  }

  if (!response.ok) {
    const code = data?.error || 'refresh_token_failed';
    const message = data?.error_description || data?.message || `Google Drive token refresh failed (${response.status})`;
    fail(code, message, response.status);
  }

  const accessToken = data.access_token;
  const newRefreshToken = data.refresh_token || refreshToken;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  const tokenType = data.token_type || 'Bearer';
  const expiresAt = expiresIn > 0 ? Date.now() + expiresIn * 1000 : null;

  if (!accessToken) fail('invalid_token_response', 'Google token refresh missing access_token');

  return {
    accessToken,
    refreshToken: newRefreshToken,
    expiresIn,
    tokenType,
    expiresAt,
  };
}

/* ─────────────────────────────────────────────────────────────
   DROPBOX OAUTH (PKCE + REFRESH TOKEN)
───────────────────────────────────────────────────────────── */

/**
 * Builds the Dropbox OAuth authorization URL using PKCE.
 *
 * @param {object} params
 * @param {string} params.clientId - Dropbox App Key / Client ID
 * @param {string} params.redirectUri - OAuth redirect callback URI
 * @param {string} params.codeChallenge - S256 code challenge
 * @param {string} [params.state] - State parameter for CSRF mitigation
 * @param {string} [params.authorizeUrl] - Custom authorize URL override
 * @returns {string} Complete authorize URL
 */
export function buildDropboxAuthorizeUrl({
  clientId,
  redirectUri,
  codeChallenge,
  state = null,
  authorizeUrl = DROPBOX_OAUTH_AUTHORIZE_URL,
}) {
  if (!clientId || typeof clientId !== 'string') fail('invalid_client_id', 'clientId is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('invalid_redirect_uri', 'redirectUri is required');
  if (!codeChallenge || typeof codeChallenge !== 'string') fail('invalid_code_challenge', 'codeChallenge is required');

  const url = new URL(authorizeUrl);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('token_access_type', 'offline');
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (state) url.searchParams.set('state', state);

  return url.toString();
}

/**
 * Exchanges Dropbox OAuth authorization code for access & refresh tokens.
 *
 * @param {object} params
 * @param {string} params.code - Authorization code
 * @param {string} params.codeVerifier - PKCE code verifier
 * @param {string} params.redirectUri - Redirect URI used in the authorize request
 * @param {string} [params.clientId] - Dropbox App Key / Client ID
 * @param {string} [params.clientSecret] - Dropbox App Secret
 * @param {string} [params.tokenUrl] - Token endpoint URL override
 * @param {typeof fetch} [params.fetchImpl] - Fetch implementation
 * @returns {Promise<{ accessToken: string, refreshToken: string, expiresIn: number, tokenType: string, accountId: string|null, uid: string|null, expiresAt: number|null }>}
 */
export async function exchangeDropboxOAuthCode({
  code,
  codeVerifier,
  redirectUri,
  clientId = process.env.DROPBOX_APP_KEY || process.env.DROPBOX_CLIENT_ID,
  clientSecret = process.env.DROPBOX_APP_SECRET || process.env.DROPBOX_CLIENT_SECRET,
  tokenUrl = DROPBOX_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!code || typeof code !== 'string') fail('missing_code', 'OAuth code is required');
  if (!codeVerifier || typeof codeVerifier !== 'string') fail('missing_code_verifier', 'PKCE codeVerifier is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('missing_redirect_uri', 'redirectUri is required');

  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers,
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Dropbox OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    fail('invalid_token_response', 'Dropbox token endpoint returned non-JSON response', response.status);
  }

  if (!response.ok) {
    const code = data?.error || 'oauth_exchange_failed';
    const message = data?.error_description || data?.message || `Dropbox OAuth exchange failed (${response.status})`;
    fail(code, message, response.status);
  }

  const accessToken = data.access_token;
  const refreshToken = data.refresh_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  const tokenType = data.token_type || 'Bearer';
  const expiresAt = expiresIn > 0 ? Date.now() + expiresIn * 1000 : null;

  if (!accessToken) fail('invalid_token_response', 'Dropbox token response missing access_token');

  return {
    accessToken,
    refreshToken: refreshToken || null,
    expiresIn,
    tokenType,
    accountId: data.account_id || null,
    uid: data.uid || null,
    expiresAt,
  };
}

/**
 * Refreshes an expired Dropbox access token using the stored refresh token.
 *
 * @param {object} params
 * @param {string} params.refreshToken - Dropbox refresh token
 * @param {string} [params.clientId] - Dropbox App Key / Client ID
 * @param {string} [params.clientSecret] - Dropbox App Secret
 * @param {string} [params.tokenUrl] - Token endpoint URL override
 * @param {typeof fetch} [params.fetchImpl] - Fetch implementation
 * @returns {Promise<{ accessToken: string, refreshToken: string, expiresIn: number, tokenType: string, expiresAt: number|null }>}
 */
export async function refreshDropboxOAuthToken({
  refreshToken,
  clientId = process.env.DROPBOX_APP_KEY || process.env.DROPBOX_CLIENT_ID,
  clientSecret = process.env.DROPBOX_APP_SECRET || process.env.DROPBOX_CLIENT_SECRET,
  tokenUrl = DROPBOX_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!refreshToken || typeof refreshToken !== 'string') {
    fail('missing_refresh_token', 'refreshToken is required');
  }

  const params = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers,
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Dropbox OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    fail('invalid_token_response', 'Dropbox token endpoint returned non-JSON response', response.status);
  }

  if (!response.ok) {
    const code = data?.error || 'refresh_token_failed';
    const message = data?.error_description || data?.message || `Dropbox token refresh failed (${response.status})`;
    fail(code, message, response.status);
  }

  const accessToken = data.access_token;
  const newRefreshToken = data.refresh_token || refreshToken;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  const tokenType = data.token_type || 'Bearer';
  const expiresAt = expiresIn > 0 ? Date.now() + expiresIn * 1000 : null;

  if (!accessToken) fail('invalid_token_response', 'Dropbox token refresh missing access_token');

  return {
    accessToken,
    refreshToken: newRefreshToken,
    expiresIn,
    tokenType,
    expiresAt,
  };
}

/* ─────────────────────────────────────────────────────────────
   AWS S3 OIDC WEB IDENTITY FEDERATION ("S3 OAUTH")
───────────────────────────────────────────────────────────── */

/**
 * Exchanges a Web Identity OIDC token (such as a Google Cloud Run identity token)
 * for temporary AWS STS credentials via AssumeRoleWithWebIdentity.
 *
 * This provides zero-IAM-key S3 bucket custody: the runner authenticates to AWS S3
 * entirely using cryptographically signed OIDC claims from Google Cloud or an OAuth identity provider.
 *
 * @param {object} params
 * @param {string} params.roleArn - The AWS IAM Role ARN to assume (e.g. arn:aws:iam::123456789012:role/PortabaseRunner)
 * @param {string} params.webIdentityToken - OIDC JWT token
 * @param {string} [params.roleSessionName='portabase-runner-session'] - Session identifier
 * @param {number} [params.durationSeconds=3600] - Session validity duration in seconds (900-43200)
 * @param {string} [params.stsUrl=AWS_STS_URL] - AWS STS endpoint URL
 * @param {typeof fetch} [params.fetchImpl=globalThis.fetch] - Fetch implementation
 * @returns {Promise<{ accessKeyId: string, secretAccessKey: string, sessionToken: string, expiration: string, bucketRegion: string }>}
 */
export async function exchangeAwsS3WebIdentityToken({
  roleArn,
  webIdentityToken,
  roleSessionName = 'portabase-runner-session',
  durationSeconds = 3600,
  stsUrl = AWS_STS_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!roleArn || !/^arn:aws[a-z0-9-]*:iam::[0-9]{12}:role\/[a-zA-Z0-9+=,.@_-]+$/.test(roleArn)) {
    fail('invalid_role_arn', 'Valid AWS IAM Role ARN is required');
  }
  if (!webIdentityToken || typeof webIdentityToken !== 'string') {
    fail('missing_web_identity_token', 'Web identity token is required');
  }

  const params = new URLSearchParams({
    Action: 'AssumeRoleWithWebIdentity',
    Version: '2011-06-15',
    RoleArn: roleArn,
    RoleSessionName: roleSessionName,
    WebIdentityToken: webIdentityToken,
    DurationSeconds: String(durationSeconds),
  });

  let response;
  try {
    response = await fetchImpl(stsUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json, text/xml',
      },
      body: params.toString(),
    });
  } catch (err) {
    fail('sts_network_error', `Could not reach AWS STS endpoint: ${err.message}`, 502);
  }

  const text = await response.text();

  if (!response.ok) {
    // Parse error from XML or JSON
    const codeMatch = text.match(/<Code>([^<]+)<\/Code>/i);
    const messageMatch = text.match(/<Message>([^<]+)<\/Message>/i);
    const errCode = codeMatch ? codeMatch[1] : 'sts_assume_role_failed';
    const errMsg = messageMatch ? messageMatch[1] : `AWS STS returned HTTP ${response.status}: ${text}`;
    fail(errCode, errMsg, response.status);
  }

  // Attempt JSON parse first
  try {
    const json = JSON.parse(text);
    const creds =
      json.AssumeRoleWithWebIdentityResponse?.AssumeRoleWithWebIdentityResult?.Credentials ||
      json.Credentials;
    if (creds?.AccessKeyId && creds?.SecretAccessKey) {
      return {
        accessKeyId: creds.AccessKeyId,
        secretAccessKey: creds.SecretAccessKey,
        sessionToken: creds.SessionToken,
        expiration: creds.Expiration,
        bucketRegion: 'us-east-1',
      };
    }
  } catch {
    // Fall back to XML parsing
  }

  // Parse XML elements
  const accessKeyMatch = text.match(/<AccessKeyId>([^<]+)<\/AccessKeyId>/i);
  const secretKeyMatch = text.match(/<SecretAccessKey>([^<]+)<\/SecretAccessKey>/i);
  const sessionTokenMatch = text.match(/<SessionToken>([^<]+)<\/SessionToken>/i);
  const expirationMatch = text.match(/<Expiration>([^<]+)<\/Expiration>/i);

  if (!accessKeyMatch || !secretKeyMatch) {
    fail('invalid_sts_response', 'AWS STS response missing required credentials');
  }

  return {
    accessKeyId: accessKeyMatch[1],
    secretAccessKey: secretKeyMatch[1],
    sessionToken: sessionTokenMatch ? sessionTokenMatch[1] : null,
    expiration: expirationMatch ? expirationMatch[1] : null,
    bucketRegion: 'us-east-1',
  };
}

/**
 * Builds the 1-Click AWS Console CloudFormation Quick-Create review URL.
 *
 * This enables customers to deploy an S3 bucket and OIDC Trust Role in 1 click
 * directly from the AWS Console without having to manually copy-paste IAM JSON policies
 * or generate static IAM user keys.
 *
 * @param {object} params
 * @param {string} [params.region='us-east-1'] - AWS Region
 * @param {string} params.bucketName - Desired S3 bucket name
 * @param {string} [params.oidcClientId='https://accounts.google.com'] - OIDC Client ID / Audience
 * @param {string} [params.roleName='PortabaseS3RunnerRole'] - IAM Role Name
 * @param {string} [params.stackName='PortabaseS3Storage'] - CloudFormation Stack Name
 * @returns {string} 1-Click AWS Console URL
 */
export function buildAwsS3QuickCreateUrl({
  region = 'us-east-1',
  bucketName = 'my-portabase-backups',
  oidcClientId = 'https://accounts.google.com',
  roleName = 'PortabaseS3RunnerRole',
  stackName = 'PortabaseS3Storage',
} = {}) {
  const templateBaseUrl = 'https://s3.amazonaws.com/portabase-cloudformation-templates/s3-oidc-runner-role.yaml';
  const url = new URL(`https://${region}.console.aws.amazon.com/cloudformation/home`);
  url.searchParams.set('region', region);
  url.hash = `/stacks/create/review?stackName=${encodeURIComponent(stackName)}&templateURL=${encodeURIComponent(templateBaseUrl)}&param_BucketName=${encodeURIComponent(bucketName)}&param_OidcClientId=${encodeURIComponent(oidcClientId)}&param_RoleName=${encodeURIComponent(roleName)}`;
  return url.toString();
}

/**
 * Declarative AWS CloudFormation YAML template for 1-click S3 + OIDC IAM Role provisioning.
 *
 * @param {object} params
 * @param {string} params.bucketName
 * @param {string} params.oidcClientId
 * @param {string} params.roleName
 * @returns {string} YAML template string
 */
export function buildAwsS3OidcCloudFormationTemplate({
  bucketName = 'my-portabase-backups',
  oidcClientId = 'https://accounts.google.com',
  roleName = 'PortabaseS3RunnerRole',
} = {}) {
  return `AWSTemplateFormatVersion: '2010-09-09'
Description: 'Portabase S3 Storage with OIDC Web Identity Federation (Zero IAM Keys)'
Parameters:
  BucketName:
    Type: String
    Default: '${bucketName}'
    Description: 'Name of the S3 bucket for Portabase encrypted capsules'
  OidcClientId:
    Type: String
    Default: '${oidcClientId}'
    Description: 'OIDC Client ID / Audience from Google Cloud or Portabase Runner'
  RoleName:
    Type: String
    Default: '${roleName}'
    Description: 'Name of the IAM Role assumed by the Portabase Runner'

Resources:
  PortabaseBackupBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref BucketName
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: AES256
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
      VersioningConfiguration:
        Status: Enabled

  PortabaseRunnerRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref RoleName
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Federated: 'accounts.google.com'
            Action: 'sts:AssumeRoleWithWebIdentity'
            Condition:
              StringEquals:
                'accounts.google.com:aud': !Ref OidcClientId
      Policies:
        - PolicyName: PortabaseS3CapsuleAccess
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - 's3:PutObject'
                  - 's3:GetObject'
                  - 's3:ListBucket'
                  - 's3:GetBucketLocation'
                Resource:
                  - !Sub 'arn:aws:s3:::\${BucketName}'
                  - !Sub 'arn:aws:s3:::\${BucketName}/*'

Outputs:
  RoleArn:
    Description: 'Role ARN to supply to Portabase Runner'
    Value: !GetAtt PortabaseRunnerRole.Arn
  BucketName:
    Description: 'S3 Bucket Name'
    Value: !Ref PortabaseBackupBucket
`;
}

/* ─────────────────────────────────────────────────────────────
   MICROSOFT ONEDRIVE OAUTH (MICROSOFT GRAPH PKCE + REFRESH TOKEN)
───────────────────────────────────────────────────────────── */

export function buildOneDriveAuthorizeUrl({
  clientId,
  redirectUri,
  codeChallenge,
  state = null,
  scope = DEFAULT_ONEDRIVE_SCOPE,
  authorizeUrl = ONEDRIVE_OAUTH_AUTHORIZE_URL,
}) {
  if (!clientId || typeof clientId !== 'string') fail('invalid_client_id', 'clientId is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('invalid_redirect_uri', 'redirectUri is required');
  if (!codeChallenge || typeof codeChallenge !== 'string') fail('invalid_code_challenge', 'codeChallenge is required');

  const url = new URL(authorizeUrl);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('response_mode', 'query');
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (scope) url.searchParams.set('scope', scope);
  if (state) url.searchParams.set('state', state);
  return url.toString();
}

export async function exchangeOneDriveOAuthCode({
  code,
  codeVerifier,
  redirectUri,
  clientId = process.env.ONEDRIVE_CLIENT_ID || process.env.MICROSOFT_CLIENT_ID,
  clientSecret = process.env.ONEDRIVE_CLIENT_SECRET || process.env.MICROSOFT_CLIENT_SECRET,
  scope = DEFAULT_ONEDRIVE_SCOPE,
  tokenUrl = ONEDRIVE_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!code || typeof code !== 'string') fail('missing_code', 'OAuth code is required');
  if (!codeVerifier || typeof codeVerifier !== 'string') fail('missing_code_verifier', 'PKCE codeVerifier is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('missing_redirect_uri', 'redirectUri is required');

  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);
  if (scope) params.set('scope', scope);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Microsoft OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try { data = await response.json(); } catch {
    fail('invalid_token_response', 'Microsoft token endpoint returned non-JSON response', response.status);
  }
  if (!response.ok) {
    fail(data?.error || 'oauth_exchange_failed', data?.error_description || `OneDrive OAuth exchange failed (${response.status})`, response.status);
  }
  const accessToken = data.access_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  if (!accessToken) fail('invalid_token_response', 'OneDrive token response missing access_token');
  return {
    accessToken,
    refreshToken: data.refresh_token || null,
    expiresIn,
    tokenType: data.token_type || 'Bearer',
    scope: data.scope || scope,
    expiresAt: expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
  };
}

export async function refreshOneDriveOAuthToken({
  refreshToken,
  clientId = process.env.ONEDRIVE_CLIENT_ID || process.env.MICROSOFT_CLIENT_ID,
  clientSecret = process.env.ONEDRIVE_CLIENT_SECRET || process.env.MICROSOFT_CLIENT_SECRET,
  scope = DEFAULT_ONEDRIVE_SCOPE,
  tokenUrl = ONEDRIVE_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!refreshToken || typeof refreshToken !== 'string') fail('missing_refresh_token', 'refreshToken is required');
  const params = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);
  if (scope) params.set('scope', scope);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Microsoft OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try { data = await response.json(); } catch {
    fail('invalid_token_response', 'Microsoft token endpoint returned non-JSON response', response.status);
  }
  if (!response.ok) {
    fail(data?.error || 'refresh_token_failed', data?.error_description || `OneDrive token refresh failed (${response.status})`, response.status);
  }
  const accessToken = data.access_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  if (!accessToken) fail('invalid_token_response', 'OneDrive token refresh missing access_token');
  return {
    accessToken,
    refreshToken: data.refresh_token || refreshToken,
    expiresIn,
    tokenType: data.token_type || 'Bearer',
    expiresAt: expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
  };
}

/* ─────────────────────────────────────────────────────────────
   BOX OAUTH (PKCE + REFRESH TOKEN)
───────────────────────────────────────────────────────────── */

export function buildBoxAuthorizeUrl({
  clientId,
  redirectUri,
  codeChallenge,
  state = null,
  authorizeUrl = BOX_OAUTH_AUTHORIZE_URL,
}) {
  if (!clientId || typeof clientId !== 'string') fail('invalid_client_id', 'clientId is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('invalid_redirect_uri', 'redirectUri is required');
  if (!codeChallenge || typeof codeChallenge !== 'string') fail('invalid_code_challenge', 'codeChallenge is required');

  const url = new URL(authorizeUrl);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (state) url.searchParams.set('state', state);
  return url.toString();
}

export async function exchangeBoxOAuthCode({
  code,
  codeVerifier,
  redirectUri,
  clientId = process.env.BOX_CLIENT_ID,
  clientSecret = process.env.BOX_CLIENT_SECRET,
  tokenUrl = BOX_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!code || typeof code !== 'string') fail('missing_code', 'OAuth code is required');
  if (!codeVerifier || typeof codeVerifier !== 'string') fail('missing_code_verifier', 'PKCE codeVerifier is required');
  if (!redirectUri || typeof redirectUri !== 'string') fail('missing_redirect_uri', 'redirectUri is required');

  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Box OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try { data = await response.json(); } catch {
    fail('invalid_token_response', 'Box token endpoint returned non-JSON response', response.status);
  }
  if (!response.ok) {
    fail(data?.error || 'oauth_exchange_failed', data?.error_description || `Box OAuth exchange failed (${response.status})`, response.status);
  }
  const accessToken = data.access_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  if (!accessToken) fail('invalid_token_response', 'Box token response missing access_token');
  return {
    accessToken,
    refreshToken: data.refresh_token || null,
    expiresIn,
    tokenType: data.token_type || 'Bearer',
    expiresAt: expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
  };
}

export async function refreshBoxOAuthToken({
  refreshToken,
  clientId = process.env.BOX_CLIENT_ID,
  clientSecret = process.env.BOX_CLIENT_SECRET,
  tokenUrl = BOX_OAUTH_TOKEN_URL,
  fetchImpl = globalThis.fetch,
}) {
  if (!refreshToken || typeof refreshToken !== 'string') fail('missing_refresh_token', 'refreshToken is required');
  const params = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken });
  if (clientId) params.set('client_id', clientId);
  if (clientSecret) params.set('client_secret', clientSecret);

  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: params.toString(),
    });
  } catch (err) {
    fail('oauth_network_error', `Could not reach Box OAuth token endpoint: ${err.message}`, 502);
  }

  let data;
  try { data = await response.json(); } catch {
    fail('invalid_token_response', 'Box token endpoint returned non-JSON response', response.status);
  }
  if (!response.ok) {
    fail(data?.error || 'refresh_token_failed', data?.error_description || `Box token refresh failed (${response.status})`, response.status);
  }
  const accessToken = data.access_token;
  const expiresIn = typeof data.expires_in === 'number' ? data.expires_in : Number(data.expires_in) || 0;
  if (!accessToken) fail('invalid_token_response', 'Box token refresh missing access_token');
  return {
    accessToken,
    refreshToken: data.refresh_token || refreshToken,
    expiresIn,
    tokenType: data.token_type || 'Bearer',
    expiresAt: expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
  };
}

/* ─────────────────────────────────────────────────────────────
   UNIFIED RUNNER OAUTH EXCHANGE, AWS S3 CREDENTIAL VALIDATOR & QUOTA PROBES
───────────────────────────────────────────────────────────── */

const S3_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/;
const AWS_ACCESS_KEY_RE = /^(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}$/;
const AWS_ROLE_ARN_RE = /^arn:aws[a-z0-9-]*:iam::[0-9]{12}:role\/[a-zA-Z0-9+=,.@_/-]+$/;
const S3_PREFIX_RE = /^[A-Za-z0-9!_.*'()/-]{0,256}$/;

/**
 * Validates customer-provided AWS S3 credentials sealed directly into the confidential runner.
 * Supports static IAM key pairs (AKIA...), temporary STS credentials (ASIA... + sessionToken),
 * or zero-key OIDC IAM Role ARN (AssumeRoleWithWebIdentity).
 * Never embeds secret values in error messages.
 */
export function validateAwsS3Credentials(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('invalid_s3_credentials', 'S3 configuration object is required');
  const bucket = String(raw.bucket || '').trim();
  const region = String(raw.region || 'us-east-1').trim();
  const prefix = String(raw.prefix || '').trim().replace(/^\/+/, '');
  if (!S3_BUCKET_RE.test(bucket)) fail('invalid_s3_bucket', 'Valid S3 bucket name is required');
  if (!AWS_REGION_RE.test(region)) fail('invalid_s3_region', 'Valid AWS region is required');
  if (!S3_PREFIX_RE.test(prefix) || prefix.includes('..')) fail('invalid_s3_prefix', 'Invalid S3 key prefix');

  const authMode = raw.authMode === 'oidc' || (!raw.accessKeyId && raw.roleArn) ? 'oidc' : 'keys';
  if (authMode === 'oidc') {
    const roleArn = String(raw.roleArn || '').trim();
    if (!AWS_ROLE_ARN_RE.test(roleArn)) fail('invalid_role_arn', 'Valid AWS IAM Role ARN is required');
    return { provider: 's3', authMode: 'oidc', bucket, region, prefix, roleArn };
  }

  const accessKeyId = String(raw.accessKeyId || '').trim();
  const secretAccessKey = String(raw.secretAccessKey || '').trim();
  const sessionToken = raw.sessionToken ? String(raw.sessionToken).trim() : null;
  if (!AWS_ACCESS_KEY_RE.test(accessKeyId)) fail('invalid_aws_access_key', 'Valid AWS Access Key ID (AKIA… or ASIA…) is required');
  if (secretAccessKey.length < 16 || secretAccessKey.length > 256 || /\s/.test(secretAccessKey)) {
    fail('invalid_aws_secret_key', 'Valid AWS Secret Access Key is required');
  }
  if (accessKeyId.startsWith('ASIA') && !sessionToken) {
    fail('missing_aws_session_token', 'Temporary AWS credentials (ASIA…) require a session token');
  }
  if (sessionToken && (sessionToken.length < 16 || sessionToken.length > 4096 || /\s/.test(sessionToken))) {
    fail('invalid_aws_session_token', 'Invalid AWS session token');
  }
  return {
    provider: 's3',
    authMode: sessionToken ? 'sts' : 'keys',
    bucket,
    region,
    prefix,
    accessKeyId,
    secretAccessKey,
    ...(sessionToken ? { sessionToken } : {}),
  };
}

const CF_ACCOUNT_ID_RE = /^[a-f0-9]{32}$/i;

/**
 * Validates customer-provided Cloudflare R2 credentials sealed directly into the confidential runner.
 * Supports either:
 *   - S3-compatible R2 keys (`authMode: 's3-keys'`, `accessKeyId` + `secretAccessKey`) against
 *     `https://<accountId>.r2.cloudflarestorage.com`, or
 *   - Cloudflare R2 API token (`authMode: 'api-token'`, `apiToken`).
 * Never embeds secret values in error messages.
 */
export function validateCloudflareR2Credentials(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('invalid_r2_credentials', 'Cloudflare R2 configuration object is required');
  const accountId = String(raw.accountId || '').trim().toLowerCase();
  const bucket = String(raw.bucket || '').trim();
  const prefix = String(raw.prefix || '').trim().replace(/^\/+/, '');
  if (!CF_ACCOUNT_ID_RE.test(accountId)) fail('invalid_r2_account_id', 'Valid 32-character Cloudflare Account ID is required');
  if (!S3_BUCKET_RE.test(bucket)) fail('invalid_r2_bucket', 'Valid Cloudflare R2 bucket name is required');
  if (!S3_PREFIX_RE.test(prefix) || prefix.includes('..')) fail('invalid_r2_prefix', 'Invalid Cloudflare R2 key prefix');

  const endpoint = `https://${accountId}.r2.cloudflarestorage.com`;
  const authMode = raw.authMode === 'api-token' || (!raw.accessKeyId && raw.apiToken) ? 'api-token' : 's3-keys';
  if (authMode === 'api-token') {
    const apiToken = String(raw.apiToken || '').trim();
    if (apiToken.length < 24 || apiToken.length > 256 || /\s/.test(apiToken)) {
      fail('invalid_r2_api_token', 'Valid Cloudflare R2 API token is required');
    }
    return { provider: 'r2', authMode: 'api-token', accountId, bucket, prefix, endpoint, apiToken };
  }

  const accessKeyId = String(raw.accessKeyId || '').trim();
  const secretAccessKey = String(raw.secretAccessKey || '').trim();
  if (accessKeyId.length < 16 || accessKeyId.length > 128 || /\s/.test(accessKeyId)) {
    fail('invalid_r2_access_key', 'Valid Cloudflare R2 Access Key ID is required');
  }
  if (secretAccessKey.length < 24 || secretAccessKey.length > 256 || /\s/.test(secretAccessKey)) {
    fail('invalid_r2_secret_key', 'Valid Cloudflare R2 Secret Access Key is required');
  }
  return { provider: 'r2', authMode: 's3-keys', accountId, bucket, prefix, endpoint, accessKeyId, secretAccessKey };
}

/**
 * Fail-early Cloudflare R2 bucket reachability probe (read-only metadata check via Cloudflare API).
 * Returns `{ provider: 'r2', status: 'ok' | 'auth_refused' | 'not_found' | 'unreachable', bucket }`.
 */
export async function probeCloudflareR2Bucket({ accountId, bucket, apiToken, fetchImpl = globalThis.fetch }) {
  const acct = String(accountId || '').trim().toLowerCase();
  const bkt = String(bucket || '').trim();
  if (!CF_ACCOUNT_ID_RE.test(acct) || !S3_BUCKET_RE.test(bkt) || !apiToken) {
    fail('invalid_r2_credentials', 'Valid accountId, bucket, and apiToken are required');
  }
  const signal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(QUOTA_TIMEOUT_MS) : undefined;
  let res;
  try {
    res = await fetchImpl(`https://api.cloudflare.com/client/v4/accounts/${acct}/r2/buckets/${encodeURIComponent(bkt)}`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${apiToken}`, Accept: 'application/json' },
      signal,
      redirect: 'error',
    });
  } catch {
    return { provider: 'r2', status: 'unreachable', bucket: bkt, freeBytes: null, fits: null };
  }
  if (res.status === 401 || res.status === 403) {
    return { provider: 'r2', status: 'auth_refused', bucket: bkt, freeBytes: null, fits: null };
  }
  if (res.status === 404) {
    return { provider: 'r2', status: 'not_found', bucket: bkt, freeBytes: null, fits: null };
  }
  if (!res.ok) {
    return { provider: 'r2', status: 'unreadable', httpStatus: res.status, bucket: bkt, freeBytes: null, fits: null };
  }
  return { provider: 'r2', status: 'ok', bucket: bkt, freeBytes: null, fits: true };
}

const GCS_BUCKET_RE = /^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/;
const GCS_HMAC_ACCESS_RE = /^GOOG[A-Za-z0-9]{12,80}$/;

/**
 * Validates customer-provided Google Cloud Storage (GCS) credentials sealed directly into
 * the confidential runner. Supports either:
 *   - GCS Interoperability HMAC keys (`authMode: 'hmac'`, `accessKeyId` starting with `GOOG…` + `secretAccessKey`)
 *     against `https://storage.googleapis.com`, or
 *   - GCS Service Account JSON key (`authMode: 'service-account'`, `serviceAccountJson` with
 *     `client_email`, `private_key`, `project_id`).
 * Never embeds secret values in error messages.
 */
export function validateGcsCredentials(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('invalid_gcs_credentials', 'Google Cloud Storage configuration is required');
  const bucket = String(raw.bucket || '').trim();
  const prefix = String(raw.prefix || '').trim().replace(/^\/+/, '');
  if (!GCS_BUCKET_RE.test(bucket)) fail('invalid_gcs_bucket', 'Valid GCS bucket name is required');
  if (!S3_PREFIX_RE.test(prefix) || prefix.includes('..')) fail('invalid_gcs_prefix', 'Invalid GCS object prefix');

  const endpoint = 'https://storage.googleapis.com';
  const authMode = raw.authMode === 'service-account' || (!raw.accessKeyId && raw.serviceAccountJson) ? 'service-account' : 'hmac';
  if (authMode === 'service-account') {
    let parsed;
    try {
      parsed = typeof raw.serviceAccountJson === 'string' ? JSON.parse(raw.serviceAccountJson) : raw.serviceAccountJson;
    } catch {
      fail('invalid_gcs_service_account', 'Service account key must be valid JSON');
    }
    const email = String(parsed?.client_email || '').trim();
    const key = String(parsed?.private_key || '').trim();
    const projectId = String(parsed?.project_id || '').trim();
    if (!email.includes('@') || !email.endsWith('.gserviceaccount.com')) fail('invalid_gcs_service_account', 'Valid Google service account client_email is required');
    if (!key.includes('BEGIN PRIVATE KEY') || key.length < 100 || key.length > 16384) fail('invalid_gcs_service_account', 'Valid service account private_key is required');
    if (!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(projectId)) fail('invalid_gcs_service_account', 'Valid GCP project_id is required');
    return {
      provider: 'gcs',
      authMode: 'service-account',
      bucket,
      prefix,
      endpoint,
      projectId,
      clientEmail: email,
      serviceAccountJson: typeof raw.serviceAccountJson === 'string' ? raw.serviceAccountJson.trim() : JSON.stringify(parsed),
    };
  }

  const accessKeyId = String(raw.accessKeyId || '').trim();
  const secretAccessKey = String(raw.secretAccessKey || '').trim();
  if (!GCS_HMAC_ACCESS_RE.test(accessKeyId)) fail('invalid_gcs_hmac_key', 'Valid GCS HMAC Access ID (GOOG…) is required');
  if (secretAccessKey.length < 24 || secretAccessKey.length > 256 || /\s/.test(secretAccessKey)) {
    fail('invalid_gcs_hmac_secret', 'Valid GCS HMAC Secret is required');
  }
  return { provider: 'gcs', authMode: 'hmac', bucket, prefix, endpoint, accessKeyId, secretAccessKey };
}

/** Fail-early GCS bucket metadata probe using a short-lived GCP OAuth2 access token. */
export async function probeGcsBucket({ bucket, accessToken, fetchImpl = globalThis.fetch }) {
  const bkt = String(bucket || '').trim();
  if (!GCS_BUCKET_RE.test(bkt) || !accessToken) fail('invalid_gcs_credentials', 'Valid GCS bucket and accessToken are required');
  const signal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(QUOTA_TIMEOUT_MS) : undefined;
  let res;
  try {
    res = await fetchImpl(`https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bkt)}`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
      signal,
      redirect: 'error',
    });
  } catch {
    return { provider: 'gcs', status: 'unreachable', bucket: bkt, freeBytes: null, fits: null };
  }
  if (res.status === 401 || res.status === 403) return { provider: 'gcs', status: 'auth_refused', bucket: bkt, freeBytes: null, fits: null };
  if (res.status === 404) return { provider: 'gcs', status: 'not_found', bucket: bkt, freeBytes: null, fits: null };
  if (!res.ok) return { provider: 'gcs', status: 'unreadable', httpStatus: res.status, bucket: bkt, freeBytes: null, fits: null };
  return { provider: 'gcs', status: 'ok', bucket: bkt, freeBytes: null, fits: true };
}

/**
 * Renews a saved sign-in inside the confidential runner (scheduled capsules): swaps a refresh token for an access token with the app secret
 * this runner holds. Dropbox and Google Drive only. A reply with no new refresh token keeps the old one (both providers usually send none).
 * Errors carry { code, status }: a provider's refusal keeps its HTTP status, a network failure is 502 oauth_network_error.
 */
export async function refreshRunnerStorageOAuth({ provider, refreshToken, clientId, clientSecret, fetchImpl = globalThis.fetch }) {
  if (provider === 'dropbox') return { provider, ...(await refreshDropboxOAuthToken({ refreshToken, clientId, clientSecret, fetchImpl })) };
  if (provider === 'google-drive') return { provider, ...(await refreshGoogleDriveOAuthToken({ refreshToken, clientId, clientSecret, fetchImpl })) };
  fail('unsupported_storage_provider', 'Unsupported OAuth storage provider');
}

/**
 * Exchanges a browser-sealed PKCE authorization code inside the confidential runner VM
 * for any of the top 4 OAuth storage providers: dropbox, google-drive, onedrive, box.
 */
export async function exchangeRunnerStorageOAuth({ provider, code, codeVerifier, redirectUri, clientId, clientSecret, fetchImpl = globalThis.fetch }) {
  if (provider === 'dropbox') {
    return { provider, ...(await exchangeDropboxOAuthCode({ code, codeVerifier, redirectUri, clientId, clientSecret, fetchImpl })) };
  }
  if (provider === 'google-drive') {
    return { provider, ...(await exchangeGoogleDriveOAuthCode({ code, codeVerifier, redirectUri, clientId, clientSecret, fetchImpl })) };
  }
  if (provider === 'onedrive') {
    return { provider, ...(await exchangeOneDriveOAuthCode({ code, codeVerifier, redirectUri, clientId, clientSecret, fetchImpl })) };
  }
  if (provider === 'box') {
    return { provider, ...(await exchangeBoxOAuthCode({ code, codeVerifier, redirectUri, clientId, clientSecret, fetchImpl })) };
  }
  fail('unsupported_storage_provider', 'Unsupported OAuth storage provider');
}

const QUOTA_TIMEOUT_MS = 4000;
const safeBytes = value => (typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : null);

/**
 * Fail-early storage quota check executed inside the confidential runner before any transfer begins.
 * Returns normalized `{ provider, status, totalBytes, usedBytes, freeBytes, fits }` — never exposes
 * account emails, folder names, or raw provider bodies.
 */
export async function fetchStorageVaultQuota({ provider, accessToken, neededBytes = 0, fetchImpl = globalThis.fetch }) {
  if (!RUNNER_OAUTH_STORAGE_PROVIDERS.includes(provider)) fail('unsupported_storage_provider', 'Unsupported storage provider');
  if (!accessToken || typeof accessToken !== 'string') fail('missing_access_token', 'Access token is required');
  const needed = Math.max(0, Number(neededBytes) || 0);
  const headers = { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' };
  const signal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(QUOTA_TIMEOUT_MS) : undefined;

  let res;
  try {
    if (provider === 'dropbox') {
      res = await fetchImpl('https://api.dropboxapi.com/2/users/get_space_usage', { method: 'POST', headers, signal, redirect: 'error' });
    } else if (provider === 'google-drive') {
      res = await fetchImpl('https://www.googleapis.com/drive/v3/about?fields=storageQuota', { method: 'GET', headers, signal, redirect: 'error' });
    } else if (provider === 'onedrive') {
      res = await fetchImpl('https://graph.microsoft.com/v1.0/me/drive?$select=quota', { method: 'GET', headers, signal, redirect: 'error' });
    } else if (provider === 'box') {
      res = await fetchImpl('https://api.box.com/2.0/users/me?fields=space_amount,space_used', { method: 'GET', headers, signal, redirect: 'error' });
    }
  } catch {
    return { provider, status: 'unreachable', totalBytes: null, usedBytes: null, freeBytes: null, fits: null };
  }

  if (!res || !res.ok) {
    // Least-privilege Dropbox apps often omit `account_info.read` while still having full
    // file/app-folder write permissions. Verify connectivity via `files/list_folder` before
    // treating a 401 on `get_space_usage` as refused credentials.
    if (provider === 'dropbox' && (res?.status === 400 || res?.status === 401 || res?.status === 403)) {
      try {
        const probe = await fetchImpl('https://api.dropboxapi.com/2/files/list_folder', {
          method: 'POST',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify({ path: '', limit: 1 }),
          signal,
          redirect: 'error',
        });
        if (probe && probe.ok) {
          return { provider, status: 'ok', quotaUnreadable: true, totalBytes: null, usedBytes: null, freeBytes: null, fits: null };
        }
      } catch { /* fall through to auth_refused */ }
    }
    return { provider, status: res?.status === 401 || res?.status === 403 ? 'auth_refused' : 'unreadable', httpStatus: res?.status ?? null, totalBytes: null, usedBytes: null, freeBytes: null, fits: null };
  }

  let data;
  try { data = await res.json(); } catch {
    return { provider, status: 'unreadable', totalBytes: null, usedBytes: null, freeBytes: null, fits: null };
  }

  let totalBytes = null;
  let usedBytes = null;
  let freeBytes = null;
  if (provider === 'dropbox') {
    usedBytes = safeBytes(data?.used);
    totalBytes = safeBytes(data?.allocation?.allocated);
    if (totalBytes != null && usedBytes != null) freeBytes = Math.max(0, totalBytes - usedBytes);
  } else if (provider === 'google-drive') {
    const q = data?.storageQuota || {};
    totalBytes = q.limit !== undefined ? safeBytes(Number(q.limit)) : null;
    usedBytes = q.usage !== undefined ? safeBytes(Number(q.usage)) : null;
    if (totalBytes != null && usedBytes != null) freeBytes = Math.max(0, totalBytes - usedBytes);
  } else if (provider === 'onedrive') {
    const q = data?.quota || {};
    totalBytes = safeBytes(q.total);
    usedBytes = safeBytes(q.used);
    freeBytes = safeBytes(q.remaining) ?? (totalBytes != null && usedBytes != null ? Math.max(0, totalBytes - usedBytes) : null);
  } else if (provider === 'box') {
    totalBytes = safeBytes(data?.space_amount);
    usedBytes = safeBytes(data?.space_used);
    if (totalBytes != null && usedBytes != null) freeBytes = Math.max(0, totalBytes - usedBytes);
  }

  const fits = freeBytes === null ? null : freeBytes >= needed;
  return { provider, status: 'ok', totalBytes, usedBytes, freeBytes, fits };
}
