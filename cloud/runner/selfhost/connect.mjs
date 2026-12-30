/** The runner's encrypted way to the customer's new server: OpenSSH with a server identity the runner itself made (never "trust on first use"). */
import { spawn } from 'node:child_process';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { connect } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { childBaseEnv } from '../child-env.mjs';
import { parseStatus, TUNNEL_API_PORT, TUNNEL_DB_PORT } from './setup.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };
const PROXY = fileURLToPath(new URL('./ssh-proxy.mjs', import.meta.url));
const MAX_OUT = 8 * 1024 * 1024;

/** Run one command. stderr is dropped: it can carry addresses. */
export function runCommand(command, args, { input = null, timeoutMs = 60_000, spawnImpl = spawn } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawnImpl(command, args, { stdio: [input ? 'pipe' : 'ignore', 'pipe', 'ignore'], env: childBaseEnv() });
    const chunks = []; let size = 0;
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stdout.on('data', c => { size += c.length; if (size > MAX_OUT) child.kill('SIGKILL'); else chunks.push(c); });
    child.once('error', () => { clearTimeout(timer); reject(Object.assign(new Error('selfhost_command_failed'), { code: 'selfhost_command_failed' })); });
    child.once('close', code => { clearTimeout(timer); if (code === 0) resolve(Buffer.concat(chunks).toString('utf8')); else reject(Object.assign(new Error('selfhost_command_failed'), { code: 'selfhost_command_failed' })); });
    if (input) { child.stdin.on('error', () => {}); input.on('error', () => child.kill('SIGKILL')); input.pipe(child.stdin); }
  });
}

/** Two fresh key pairs in the runner's private work folder: the server's identity and the runner's login. */
export async function makeKeys(dir, { run = runCommand } = {}) {
  await rm(dir, { recursive: true, force: true });
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const out = {};
  for (const name of ['host', 'login']) {
    await run('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', join(dir, name)]);
    out[`${name}PrivateKey`] = (await readFile(join(dir, name), 'utf8')).replace(/\r\n/g, '\n');
    out[`${name}PublicKey`] = (await readFile(join(dir, `${name}.pub`), 'utf8')).trim();
  }
  return out;
}

/** A later sync: the login kept in the customer's sealed schedule is put back into the runner's private work folder. */
export async function restoreKeys(dir, { loginPrivateKey }) {
  await rm(dir, { recursive: true, force: true });
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await writeFile(join(dir, 'login'), loginPrivateKey, { mode: 0o600 });
}

export function sshArgs({ dir, address, bridgePort = 5001 }) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(address)) fail('selfhost_no_address');
  const q = p => `"${p.split('\\').join('/')}"`;
  return ['-F', 'none', '-i', join(dir, 'login'), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', `UserKnownHostsFile=${q(join(dir, 'known'))}`,
    '-o', 'GlobalKnownHostsFile=none', '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8',
    '-o', `ProxyCommand=${q(process.execPath)} ${q(PROXY)} ${address} ${bridgePort}`];
}

/** `authorize` runs before every login (AWS sync: a 60-second key through the customer's sync role); null when the key is already on the server. */
export function createConnection({ dir, address, hostPublicKey, authorize = null, run = runCommand, spawnImpl = spawn, sleep = ms => new Promise(r => setTimeout(r, ms)), bridgePort = 5001, probe = portOpen }) {
  const base = sshArgs({ dir, address, bridgePort }), to = `standby@${address}`;
  let tunnel = null, closed = false;
  const command = async (word, options) => { await authorize?.(); return run('ssh', [...base, to, word], options); };
  const open = async () => {
    await authorize?.();
    if (closed) return;
    tunnel = spawnImpl('ssh', [...base, '-N', '-o', 'ExitOnForwardFailure=yes', '-L', `0.0.0.0:${TUNNEL_DB_PORT}:127.0.0.1:5432`, '-L', `0.0.0.0:${TUNNEL_API_PORT}:127.0.0.1:8000`, to], { stdio: 'ignore', env: childBaseEnv() });
    tunnel.once('error', () => {});
    // A dropped tunnel comes back by itself; the copy's own retries carry it over the gap.
    tunnel.once('close', () => { if (!closed) setTimeout(reopen, 2000).unref?.(); });
  };
  const reopen = () => { if (!closed) open().catch(() => { if (!closed) setTimeout(reopen, 5000).unref?.(); }); };
  return {
    async prepare() { await writeFile(join(dir, 'known'), `${address} ${hostPublicKey}\n`, { mode: 0o600 }); },
    /** Waits for the installation; a server that is not up yet simply does not answer. */
    async waitReady({ tries = 120, everyMs = 10_000 } = {}) {
      for (let i = 0; i < tries; i++) {
        const text = await command('status', { timeoutMs: 40_000 }).catch(error => {
          // A refused role or a stopped server will not get better by waiting.
          if (['selfhost_cloud_permission_refused', 'selfhost_server_stopped', 'selfhost_runner_identity_missing'].includes(error?.code)) throw error;
          return '';
        });
        const ready = parseStatus(text);
        if (ready) return ready;
        await sleep(everyMs);
      }
      fail('selfhost_install_timeout');
    },
    async freeBytes() { const n = (await command('space')).trim(); return /^[0-9]{1,18}$/.test(n) ? Number(n) : fail('selfhost_answer_invalid'); },
    async openTunnel() {
      await open();
      for (let i = 0; i < 30; i++) { if (await probe(TUNNEL_DB_PORT) && await probe(TUNNEL_API_PORT)) return; await sleep(1000); }
      fail('selfhost_tunnel_failed');
    },
    async putFunctions(tarStream) { if ((await command('functions-put', { input: tarStream, timeoutMs: 10 * 60_000 })).trim() !== 'OK') fail('selfhost_functions_failed'); },
    async functionHashes() {
      return (await command('functions-hash')).split('\n').filter(Boolean).map(line => { const m = /^([a-f0-9]{64}) [ *]\.\/(.+)$/.exec(line); return m ? [m[2], m[1]] : fail('selfhost_functions_failed'); });
    },
    /**
     * The runner's login is removed from the server; nobody at StandbyAccount.com can come back. True only when the server said so.
     * `dropKey` removes only the first copy's own key: a later sync then needs the customer's sync role.
     */
    async close({ keepLogin = false, dropKey = false } = {}) {
      const revoked = keepLogin && !dropKey ? false : await command(dropKey ? 'drop-login' : 'close', { timeoutMs: 40_000 }).then(t => t.trim() === 'OK', () => false);
      closed = true; tunnel?.kill();
      await rm(dir, { recursive: true, force: true }).catch(() => {});
      return revoked;
    },
  };
}

function portOpen(port) {
  return new Promise(resolve => {
    const s = connect({ host: '127.0.0.1', port });
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
  });
}
