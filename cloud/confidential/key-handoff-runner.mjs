/**
 * Runner side of the confidential key hand-off (see src/lib/key-handoff.js, docs/KEY_HANDOFF.md).
 *
 * Boot: ECDH P-256 keypair + ECDSA receipt signer in memory -> attestation token with
 * eat_nonce = [keyNonce(pubkey), signingKeyNonce(signer), jobNonce(job)?] -> publish {token, publicKey, signingKey}
 * through the Portabase relay -> wait for the customer's sealed box -> open it in memory -> post a signed receipt.
 * Plaintext is returned to the caller only; nothing here logs or writes it.
 */
import { execFile } from 'node:child_process';
import { generateEnclaveKeyPair, generateReceiptSigner, signReceipt, openAsEnclave, sealToEnclave, boxHash, jobNonce, HANDOFF_SUITE, RUN_ID_RE } from '../../src/lib/key-handoff.js';
import { getAttestationToken } from './attestation.mjs';

export const HANDOFF_AUDIENCE = 'https://portabase.dev/key-handoff';
const fail = code => { throw Object.assign(new Error(code), { code }); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** Confidential Space: launcher socket. */
export const confidentialSpaceTokenProvider = (audience, nonces) => getAttestationToken(audience, nonces);

/**
 * DEV/TEST ONLY (operator-trusted). Plain Confidential VM (SEV / SEV-SNP): go-tpm-tools `gotpm token`.
 * The token carries no image digest, so the production browser verifier refuses it
 * (profile `confidential-vm`, see src/lib/key-handoff.js). Production runs use the Confidential Space
 * entrypoint (enclave-main.mjs) with confidentialSpaceTokenProvider.
 */
export function gceTpmTokenProvider(audience, nonces, { bin = 'gotpm', execFileImpl = execFile } = {}) {
  const args = ['token', '--audience', audience, ...nonces.flatMap(n => ['--custom-nonce', n])];
  return new Promise((resolve, reject) => execFileImpl(bin, args, { timeout: 60_000, maxBuffer: 1 << 20 }, (err, stdout) => {
    if (err) return reject(Object.assign(new Error('attestation_token_failed'), { code: 'attestation_token_failed' }));
    const token = String(stdout).trim();
    if (token.split('.').length !== 3) return reject(Object.assign(new Error('attestation_token_malformed'), { code: 'attestation_token_malformed' }));
    resolve(token);
  }));
}

/** https only, no userinfo. http://127.0.0.1 / localhost is accepted only when allowLocal (test mode). */
export function isAllowedRelayUrl(value, allowLocal = false) {
  let u;
  try { u = new URL(String(value)); } catch { return false; }
  if (u.username || u.password) return false;
  if (u.protocol === 'https:') return true;
  return allowLocal && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
}

async function relayPost(fetchImpl, relayUrl, agentToken, body) {
  let res;
  try {
    res = await fetchImpl(relayUrl, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(20_000),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentToken}` }, body: JSON.stringify(body) });
  } catch { fail('relay_unreachable'); }
  // A site gate / password page answers with a redirect, 401, or HTML instead of the relay's JSON.
  // Report it distinctly and never echo the body.
  const type = String(res.headers?.get?.('content-type') || '').toLowerCase();
  const gated = (res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect'
    || type.includes('text/html') || (res.status === 401 && !type.includes('json'));
  if (gated) fail('relay_gated');
  if (!res.ok) fail(`relay_${body.action}_failed`);
  try { return await res.json(); } catch { fail('relay_gated'); }
}

/** Retry a relay post on network errors / relay 5xx (never on a refusal), a few times with a short pause. */
async function relayPostRetry(fetchImpl, relayUrl, agentToken, body, { attempts = 5, pauseMs = 3000 } = {}) {
  for (let attempt = 1; ; attempt += 1) {
    try { return await relayPost(fetchImpl, relayUrl, agentToken, body); } catch (error) {
      if (attempt >= attempts || !['relay_unreachable', `relay_${body.action}_failed`].includes(error?.code)) throw error;
      await sleep(pauseMs * attempt);
    }
  }
}

/**
 * Seal `payload` (e.g. { runnerKey, keyId }) to the customer's browser reply key and post it (write-once). Only the
 * browser tab that made the reply key can open it; the relay stores ciphertext. Same box format as the sign-ins.
 */
export async function postReply({ relayUrl, runId, agentToken, replyKey, payload, fetchImpl = globalThis.fetch, pauseMs }) {
  const box = await sealToEnclave(payload, replyKey, { runId });
  return relayPostRetry(fetchImpl, relayUrl, agentToken, { action: 'reply', runId, box }, { pauseMs });
}

/**
 * Object picker (docs/OBJECT-PICKER-PLAN.md): the source's table and bucket list, sealed to the customer's browser
 * reply key (only that tab can open it). Write-once on the relay.
 */
export async function postInventory({ relayUrl, runId, agentToken, replyKey, inventory, fetchImpl = globalThis.fetch, pauseMs }) {
  const box = await sealToEnclave(inventory, replyKey, { runId });
  return relayPostRetry(fetchImpl, relayUrl, agentToken, { action: 'inventory', runId, box }, { pauseMs });
}

/**
 * Wait for the customer's picks (sealed in the browser to this copier's attested key) and open them with `open`
 * (receiveSecrets' closure). Rides out relay blips like receiveSecrets; gives up with pick_timeout.
 */
export async function awaitPick({ relayUrl, runId, agentToken, open, fetchImpl = globalThis.fetch, pollMs = 3000, timeoutMs, outageMs = 2 * 60_000, clock = Date.now }) {
  if (typeof open !== 'function') fail('pick_unavailable');
  const deadline = clock() + timeoutMs;
  let failingSince = null;
  while (clock() < deadline) {
    let box;
    try {
      ({ box } = await relayPost(fetchImpl, relayUrl, agentToken, { action: 'collectPick', runId }));
      failingSince = null;
    } catch (error) {
      if (!['relay_unreachable', 'relay_collectPick_failed'].includes(error?.code)) throw error;
      failingSince ??= clock();
      if (clock() - failingSince >= outageMs) throw error;
      await sleep(Math.min(pollMs * 2, 10_000));
      continue;
    }
    if (box) return open(box);
    await sleep(pollMs);
  }
  fail('pick_timeout');
}

/** Post the run log, already encrypted with the customer's runner key (src/lib/runner-key.js encryptRunLog). */
export async function postRunLog({ relayUrl, runId, agentToken, log, fetchImpl = globalThis.fetch, pauseMs }) {
  return relayPostRetry(fetchImpl, relayUrl, agentToken, { action: 'log', runId, log }, { pauseMs });
}

/**
 * Out-only status emitter: stage enum + numbers only (see validEvent in the relay). Best effort:
 * a failed post never interrupts the run. Never pass strings, names, paths or error text.
 */
export function createEventEmitter({ relayUrl, runId, agentToken, fetchImpl = globalThis.fetch, clock = Date.now }) {
  let seq = 0;
  return async function emit(stage, fields = {}) {
    const body = { action: 'event', runId, stage, seq: seq++, at: clock() };
    for (const k of ['pct', 'n', 'N']) if (Number.isInteger(fields[k])) body[k] = fields[k];
    try { await relayPost(fetchImpl, relayUrl, agentToken, body); } catch { /* status is optional */ }
  };
}

/**
 * Map one bench `progress …` line to a status event, extracting numbers only. Timing lines are not
 * mapped: they are printed after the whole run, so they would arrive after the files events.
 */
export function lineToEvent(line) {
  let m = /^progress db_dump ([0-9]{1,3})$/.exec(line);
  if (m && Number(m[1]) <= 100) return { stage: 'db_dump', pct: Number(m[1]) };
  m = /^progress files ([0-9]{1,9}) ([0-9]{1,9})$/.exec(line);
  if (m && Number(m[1]) <= Number(m[2])) return { stage: 'files', n: Number(m[1]), N: Number(m[2]) };
  return null;
}

/**
 * One sealed lookup (docs/KEY_HANDOFF.md): open the request with the enclave key, let `onLookup` answer it, seal the answer to
 * the one-time reply key inside the request and post it. A failure posts a fixed error word only; nothing else leaves.
 */
async function answerOneLookup({ fetchImpl, relayUrl, agentToken, runId, enclave, id, lookupBox, onLookup }) {
  let body;
  try {
    const request = await openAsEnclave(lookupBox, enclave, { runId });
    const { replyKey, result } = await onLookup(request);
    body = { action: 'lookupResult', runId, id, ok: true, box: await sealToEnclave(result, replyKey, { runId }) };
  } catch (err) {
    const code = typeof err?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(err.code) ? err.code : 'lookup_failed';
    body = { action: 'lookupResult', runId, id, ok: false, error: code };
  }
  await relayPost(fetchImpl, relayUrl, agentToken, body).catch(() => {});
}

/**
 * Returns { secrets, enclaveKeyHash, receipt, jobHash }. `secrets` = { capsulePassphrase, credentials } exactly as
 * the browser sealed it; `receipt` = boxHash(box) (what handOffSecrets() returns to the browser).
 * `job`: the job this runner actually loaded; its jobNonce is attested so the browser can check it is the job the
 * customer configured (a production browser refuses a session without it).
 */
/** The backup runner's rule: the box must carry the capsule passphrase. */
export function requireCapsulePassphrase(secrets) {
  if (typeof secrets?.capsulePassphrase !== 'string' || secrets.capsulePassphrase.length < 16) fail('invalid_capsule_passphrase');
}

export async function receiveSecrets({ relayUrl, runId, agentToken, audience = HANDOFF_AUDIENCE, job, validate = requireCapsulePassphrase,
  tokenProvider = confidentialSpaceTokenProvider, allowLocalRelay = false, onStage = async () => {}, onEarlySignIn = null, onLookup = null, fetchImpl = globalThis.fetch, pollMs = 3000, timeoutMs = 30 * 60_000, maxExtraMs = 9 * 60_000, outageMs = 2 * 60_000, clock = Date.now }) {
  if (!RUN_ID_RE.test(runId || '')) fail('invalid_run_id');
  if (!isAllowedRelayUrl(relayUrl, allowLocalRelay)) fail('invalid_relay_url');
  if (!agentToken) fail('agent_token_required');
  const jobHash = job === undefined ? undefined : await jobNonce(job);
  const enclave = await generateEnclaveKeyPair();
  const signer = await generateReceiptSigner();
  const token = await tokenProvider(audience, [enclave.nonce, signer.nonce, ...(jobHash ? [jobHash] : [])]);
  await relayPost(fetchImpl, relayUrl, agentToken, { action: 'publish', runId, suite: HANDOFF_SUITE, token, publicKey: enclave.publicKey, signingKey: signer.publicKey });
  await onStage('attested');
  // "Keep running": the relay says how much extra time the customer asked for with every collect; this runner moves its own
  // deadline by exactly that, never by more than maxExtraMs (9 minutes), and says it can (canExtend) so the relay allows it.
  const startedAt = clock();
  let deadline = startedAt + timeoutMs;
  // 2026-11-09: one dropped request among ~200 polls used to end the run (relay_unreachable). Ride out network
  // blips and relay 5xx; give up only after outageMs of nothing but failures. A gate/HTML answer still fails at once.
  let failingSince = null;
  while (clock() < deadline) {
    let box;
    try {
      const answer = await relayPost(fetchImpl, relayUrl, agentToken, { action: 'collect', runId, canExtend: true });
      box = answer.box;
      if (Number.isFinite(answer.extraMs) && answer.extraMs >= 0) deadline = Math.max(deadline, startedAt + timeoutMs + Math.min(answer.extraMs, maxExtraMs));
      failingSince = null;
      if (!box && onEarlySignIn && answer.earlySignIns && typeof answer.earlySignIns === 'object') {
        for (const side of ['source', 'target']) {
          const earlyBox = answer.earlySignIns[side];
          if (!earlyBox) continue;
          let ok = false, errCode = 'signin_exchange_failed', projectsBox = null;
          try {
            const payload = await openAsEnclave(earlyBox, enclave, { runId });
            const res = await onEarlySignIn(side, payload);
            if (res && typeof res === 'object' && res.projectsBox) projectsBox = res.projectsBox;
            ok = true;
          } catch (err) {
            errCode = typeof err?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(err.code) ? err.code : 'signin_exchange_failed';
          }
          await relayPost(fetchImpl, relayUrl, agentToken, { action: 'earlySignInResult', runId, side, ok, ...(ok ? (projectsBox ? { projectsBox } : {}) : { error: errCode }) }).catch(() => {});
        }
      }
      if (!box && onLookup && answer.lookups && typeof answer.lookups === 'object') {
        for (const [id, lookupBox] of Object.entries(answer.lookups).slice(0, 8)) await answerOneLookup({ fetchImpl, relayUrl, agentToken, runId, enclave, id, lookupBox, onLookup });
      }
    } catch (error) {
      if (!['relay_unreachable', 'relay_collect_failed'].includes(error?.code)) throw error;
      failingSince ??= clock();
      if (clock() - failingSince >= outageMs) throw error;
      await sleep(Math.min(pollMs * 2, 10_000));
      continue;
    }
    if (box) {
      const secrets = await openAsEnclave(box, enclave, { runId });
      validate(secrets);
      await onStage('key_received');
      // Signed receipt of exactly which ciphertext was consumed ("first delivery wins" evidence).
      const receipt = await signReceipt(box, signer, { runId });
      for (let attempt = 1; ; attempt += 1) {
        try { await relayPost(fetchImpl, relayUrl, agentToken, { action: 'receipt', runId, receipt }); break; } catch (error) {
          if (attempt >= 5 || !['relay_unreachable', 'relay_receipt_failed'].includes(error?.code)) throw error;
          await sleep(Math.min(pollMs * attempt, 10_000));
        }
      }
      // open: later boxes sealed by the same browser to this attested key (the object picker's picks). The private key
      // stays in this closure, in memory only.
      return { secrets, enclaveKeyHash: enclave.nonce, receipt: await boxHash(box), ...(jobHash ? { jobHash } : {}),
        open: later => openAsEnclave(later, enclave, { runId }) };
    }
    await sleep(pollMs);
  }
  fail('handoff_timeout');
}
