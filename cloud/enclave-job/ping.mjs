/**
 * Daily ping (owner 2026-11-28), runner side. A scheduled job marked `ping` opens the agent's saved sign-ins, asks the SOURCE and the
 * DESTINATION database a few tiny fixed questions, saves the renewed sign-ins and ends. It reads none of the customer's data and never
 * writes to either project. It has no way into a copy step: job.mjs returns from here and nothing else runs.
 *
 * Why it exists: a Free-plan Supabase project that sees no traffic is paused, and a saved sign-in that Supabase has stopped accepting
 * is better found early than on the day of a copy.
 */

/**
 * The only statements a ping runs, in this order. A constant on purpose: which statements Supabase counts as activity is not yet
 * confirmed and may change after a real test. Results are discarded: nothing about them is logged or returned.
 */
export const PING_STATEMENTS = Object.freeze(['SELECT 1', 'SELECT count(*) FROM pg_catalog.pg_class', 'SELECT now()']);

/**
 * One statement as sent: inside a transaction that is READ ONLY on the server. The temporary login's own session settings are not
 * enough on their own (the pooler drops startup options and the destination login is not pinned read-only), so the ping says it itself.
 */
export const readOnlyStatement = sql => `BEGIN TRANSACTION READ ONLY; ${sql}; COMMIT;`;

import { rescueSession } from './signin-copy.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };

/**
 * Run one ping. Injected: resolveSignIn (finishes the sign-ins from the bundle, returns both endpoints and a session), readValue (psql
 * with default_transaction_read_only=on, results returned and ignored here), saveBundle(session) (seals the renewed sign-ins; true or false).
 * Returns { ping: { source, target }, scheduleSaved, error? } with fixed words and booleans only.
 * A sign-in that cannot be finished throws (the caller reports its fixed code, e.g. schedule_signin_expired); a database that does not
 * answer is only `false` for that side, with the fixed word `ping_unreachable`.
 */
export async function runPing({ job, content, resolveSignIn, readValue, endpointFor, saveBundle }) {
  if (!resolveSignIn || !readValue || !saveBundle) fail('ping_unavailable');
  let resolved;
  try { resolved = await resolveSignIn({ sides: content.signIn, refs: job.expectRefs, client: job.oauth, targetClient: job.oauthTarget }); } catch (error) {
    // A sign-in was renewed, then the setup failed: the new refresh tokens are still saved (the original failure is kept).
    const rescue = rescueSession(content.signIn, error);
    if (rescue) await Promise.resolve().then(() => saveBundle(rescue)).catch(() => {});
    // A fixed word from the sign-in code (schedule_signin_expired, source_unreachable, ...) is kept; anything else is a network-type failure.
    if (typeof error?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) && error.code !== 'job_failed') throw error;
    fail('ping_unreachable');
  }
  const session = resolved.session;
  const ping = { source: false, target: false };
  let scheduleSaved = false;
  try {
    await Promise.all(['source', 'target'].map(async side => {
      try {
        const { dbUrl } = endpointFor(resolved[side], side);
        for (const statement of PING_STATEMENTS) await readValue(dbUrl, readOnlyStatement(statement));
        ping[side] = true;
      } catch { ping[side] = false; }
    }));
    // The sign-ins were renewed (Supabase rotates refresh tokens): the new ones are saved even when a database did not answer.
    scheduleSaved = (await saveBundle(session).catch(() => false)) === true;
  } finally {
    await session.close().catch(() => {});
  }
  return { ping, scheduleSaved, ...(ping.source && ping.target ? {} : { error: 'ping_unreachable' }) };
}
