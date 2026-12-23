/**
 * Raw-TCP tunnel protocol between the enclave forwarder and the parent.
 *
 * One tunnel connection carries exactly one upstream TCP connection:
 *   client -> "CONNECT host:port\n"   (max 512 bytes, one line)
 *   server -> "OK\n" then raw bytes, or "ERR <code>\n" and close.
 * TLS and the Postgres wire protocol run end-to-end over the raw bytes, so
 * the parent forwards ciphertext only. The same code runs over loopback TCP
 * in tests and over socat vsock bridges in production (see README).
 */
import { connect, createServer } from 'node:net';

export const MAX_CONNECT_LINE = 512;
export const CONNECT_RE = /^CONNECT ([a-z0-9.-]{1,253}):(\d{1,5})$/;

const fail = code => Object.assign(new Error(code), { code });

/** Parse one CONNECT line (without the newline). Throws coded errors. */
export function parseConnectLine(line) {
  const match = CONNECT_RE.exec(String(line || ''));
  if (!match) throw fail('bad_connect_line');
  const port = Number(match[2]);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw fail('bad_connect_line');
  return { host: match[1], port };
}

/**
 * Buffer splitter: feed chunks until the first newline; returns
 * {line, rest} once, throws on overlong lines. `rest` is already raw
 * tunnel payload and must be forwarded before piping the socket.
 */
export function createLineSplitter(maxLine = MAX_CONNECT_LINE) {
  let buffered = Buffer.alloc(0);
  return chunk => {
    buffered = Buffer.concat([buffered, chunk]);
    const at = buffered.indexOf(0x0a);
    if (at === -1) {
      if (buffered.length > maxLine) throw fail('connect_line_too_long');
      return null;
    }
    if (at > maxLine) throw fail('connect_line_too_long');
    const line = buffered.subarray(0, at).toString('utf8').replace(/\r$/, '');
    const rest = Buffer.from(buffered.subarray(at + 1));
    buffered = Buffer.alloc(0);
    return { line, rest };
  };
}

const defaultDial = (host, port) => new Promise((resolve, reject) => {
  const socket = connect({ host, port });
  const onError = error => { socket.destroy(); reject(error); };
  socket.once('error', onError);
  socket.once('connect', () => { socket.removeListener('error', onError); resolve(socket); });
});

/**
 * Tunnel server (parent side). `isAllowed(host, port)` is mandatory: the
 * server refuses to start without it so an open relay cannot exist by
 * accident. `dial` is injectable for tests.
 */
export function createTunnelServer({ isAllowed, dial = defaultDial, idleTimeoutMs = 30 * 60_000 } = {}) {
  if (typeof isAllowed !== 'function') throw fail('allowlist_required');
  return createServer(client => {
    client.setTimeout(idleTimeoutMs, () => client.destroy());
    const split = createLineSplitter();
    let decided = false;
    client.on('data', async chunk => {
      if (decided) return;
      let part;
      try { part = split(chunk); } catch { client.end('ERR bad_connect_line\n'); return; }
      if (!part) return;
      decided = true;
      client.removeAllListeners('data');
      let target;
      try { target = parseConnectLine(part.line); } catch { client.end('ERR bad_connect_line\n'); return; }
      if (!isAllowed(target.host, target.port)) { client.end('ERR host_not_allowed\n'); return; }
      let upstream;
      try { upstream = await dial(target.host, target.port); } catch { client.end('ERR upstream_unreachable\n'); return; }
      upstream.setTimeout?.(idleTimeoutMs, () => upstream.destroy());
      client.write('OK\n');
      if (part.rest.length) upstream.write(part.rest);
      client.pipe(upstream);
      upstream.pipe(client);
      const closeBoth = () => { client.destroy(); upstream.destroy(); };
      client.on('error', closeBoth);
      client.once('close', closeBoth);
      upstream.on('error', closeBoth);
      upstream.once('close', closeBoth);
    });
    client.on('error', () => client.destroy());
  });
}

/**
 * Tunnel client (enclave side): open one tunnelled connection through the
 * local bridge endpoint. Resolves with a connected socket positioned at the
 * first payload byte. Rejects with the server's ERR code.
 */
export function openTunnel({ bridgeHost = '127.0.0.1', bridgePort, host, port, connectImpl = connect }) {
  return new Promise((resolve, reject) => {
    const socket = connectImpl({ host: bridgeHost, port: bridgePort });
    const split = createLineSplitter(64);
    const onError = error => { socket.destroy(); reject(error); };
    socket.once('error', onError);
    socket.once('connect', () => socket.write(`CONNECT ${host}:${port}\n`));
    socket.on('data', chunk => {
      let part;
      try { part = split(chunk); } catch { socket.destroy(); reject(fail('bad_tunnel_reply')); return; }
      if (!part) return;
      socket.removeAllListeners('data');
      socket.removeListener('error', onError);
      if (part.line !== 'OK') { const code = part.line.startsWith('ERR ') ? part.line.slice(4) : 'bad_tunnel_reply'; socket.destroy(); reject(fail(code)); return; }
      if (part.rest.length) socket.unshift(part.rest);
      resolve(socket);
    });
  });
}
