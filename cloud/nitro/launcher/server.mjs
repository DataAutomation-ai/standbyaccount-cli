#!/usr/bin/env node
/**
 * pb-nitro-launcher HTTP surface: the same routes the control plane already
 * calls on pb-launcher -- POST /launch /delete /status /janitor /result --
 * served from Lambda (Function URL, handler below) or a plain Node server.
 * Auth: a launcher bearer token (only its SHA-256 is configured here).
 * /result is the enclave's smoke callback: it is authenticated by the job
 * token check in the control-plane contract plus attestation verification
 * in the launcher core, so it does not need the launcher bearer.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { EC2Client } from '@aws-sdk/client-ec2';
import { KMSClient } from '@aws-sdk/client-kms';
import { S3Client } from '@aws-sdk/client-s3';
import { CloudWatchLogsClient } from '@aws-sdk/client-cloudwatch-logs';
import { createLauncher } from './launcher.mjs';
import { configFromEnv } from './validate.mjs';

const MAX_BODY_BYTES = 128 * 1024;
const CODE_RE = /^[a-z0-9_]{1,64}$/;

function bearerMatches(header, expectedSha256Hex) {
  const match = /^Bearer ([A-Za-z0-9._~+/=-]{16,512})$/.exec(String(header || ''));
  if (!match || !/^[a-f0-9]{64}$/.test(expectedSha256Hex || '')) return false;
  const presented = createHash('sha256').update(match[1], 'utf8').digest();
  return timingSafeEqual(presented, Buffer.from(expectedSha256Hex, 'hex'));
}

export function createRouter({ launcher, tokenSha256, log = () => {} } = {}) {
  const routes = {
    '/launch': body => launcher.launch(body),
    '/delete': body => launcher.delete(body),
    '/status': body => launcher.status(body),
    '/janitor': () => launcher.janitor(),
    '/result': body => launcher.result(body),
    '/delete-bundle': body => launcher.deleteBundle(body),
    '/logs': body => launcher.logs(body),
    '/vault-list': body => launcher.vaultList(body),
    '/vault-presign': body => launcher.vaultPresign(body),
    '/vault-delete': body => launcher.vaultDelete(body),
    '/vault-enforce': body => launcher.vaultEnforce(body),
  };
  return async (path, authorization, rawBody) => {
    const route = routes[path];
    if (!route) return { status: 404, body: { error: 'not_found' } };
    if (path !== '/result' && !bearerMatches(authorization, tokenSha256)) return { status: 401, body: { error: 'unauthorized' } };
    let body = {};
    const text = String(rawBody || '');
    if (Buffer.byteLength(text) > MAX_BODY_BYTES) return { status: 413, body: { error: 'body_too_large' } };
    if (text) { try { body = JSON.parse(text); } catch { return { status: 400, body: { error: 'invalid_json' } }; } }
    try {
      const result = await route(body);
      log({ severity: 'INFO', event: 'request', route: path, jobId: typeof body?.jobId === 'string' ? body.jobId : null, status: 200 });
      return { status: 200, body: result };
    } catch (error) {
      const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 600 ? error.status : 500;
      const code = typeof error?.code === 'string' && CODE_RE.test(error.code) ? error.code : 'internal_error';
      log({ severity: status >= 500 ? 'ERROR' : 'WARNING', event: 'request', route: path, status, code });
      return { status, body: { error: code } };
    }
  };
}

export function createRuntime({ env = process.env } = {}) {
  const config = configFromEnv(env);
  const tokenSha256 = String(env.PB_NITRO_LAUNCHER_TOKEN_SHA256 || '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(tokenSha256)) throw Object.assign(new Error('invalid_config: PB_NITRO_LAUNCHER_TOKEN_SHA256'), { code: 'invalid_config' });
  const ec2ByRegion = new Map();
  const kmsByRegion = new Map();
  const s3ByRegion = new Map();
  const cwByRegion = new Map();
  const ec2ForRegion = region => {
    if (!ec2ByRegion.has(region)) ec2ByRegion.set(region, new EC2Client({ region }));
    return ec2ByRegion.get(region);
  };
  const kmsForRegion = region => {
    if (!kmsByRegion.has(region)) kmsByRegion.set(region, new KMSClient({ region }));
    return kmsByRegion.get(region);
  };
  const s3ForRegion = region => {
    if (!s3ByRegion.has(region)) s3ByRegion.set(region, new S3Client({ region }));
    return s3ByRegion.get(region);
  };
  const cwForRegion = region => {
    if (!cwByRegion.has(region)) cwByRegion.set(region, new CloudWatchLogsClient({ region }));
    return cwByRegion.get(region);
  };
  const getCredentials = async region => {
    const client = s3ForRegion(region);
    return typeof client.config?.credentials === 'function' ? client.config.credentials() : null;
  };
  const log = entry => console.log(JSON.stringify(entry));
  const launcher = createLauncher({ config, ec2ForRegion, kmsForRegion, s3ForRegion, cwForRegion, getCredentials, log });
  const router = createRouter({ launcher, tokenSha256, log });
  router.launcher = launcher;
  return router;
}

let cachedRouter = null;
/** Lambda (Function URL / API Gateway proxy) entrypoint. */
export async function handler(event) {
  cachedRouter ||= createRuntime();
  // EventBridge janitor schedule invokes the function directly (IAM-scoped by
  // the lambda permission), so it needs no bearer token.
  if (event?.source === 'aws.events') return cachedRouter.launcher.janitor();
  const path = event?.rawPath || event?.requestContext?.http?.path || '/';
  const authorization = event?.headers?.authorization || event?.headers?.Authorization || '';
  const rawBody = event?.isBase64Encoded ? Buffer.from(event.body || '', 'base64').toString('utf8') : (event?.body || '');
  const { status, body } = await cachedRouter(path, authorization, rawBody);
  return { statusCode: status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify(body) };
}

export function startServer({ env = process.env } = {}) {
  const router = createRuntime({ env });
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const { status, body } = await router(new URL(req.url, 'http://launcher').pathname, req.headers.authorization, Buffer.concat(chunks).toString('utf8'));
    const text = JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(text) });
    res.end(text);
  });
  const port = Number(env.PORT || 8080);
  server.listen(port, () => console.log(JSON.stringify({ severity: 'INFO', event: 'listening', port })));
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { startServer(); } catch (error) {
    console.error(JSON.stringify({ severity: 'ERROR', event: 'startup_failed', code: error?.code || 'startup_failed' }));
    process.exitCode = 1;
  }
}
