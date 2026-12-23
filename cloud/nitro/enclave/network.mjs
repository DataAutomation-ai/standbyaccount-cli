/**
 * The enclave's view of "the network": a local DNS responder that maps every
 * hostname to a loopback alias, plus TCP forwarders on the copy ports that
 * tunnel each connection to the parent by original hostname. Node fetch,
 * node-postgres and psql/pg_dump resolve names through /etc/resolv.conf
 * (127.0.0.1 in the enclave image), so the existing copier runs unchanged
 * while every byte still crosses the parent's allowlist-gated tunnel.
 */
import { createServer as createTcpServer, connect } from 'node:net';
import { createSocket as createUdpSocket } from 'node:dgram';
import { buildDnsResponse, createAliasAllocator, parseDnsQuery } from '../lib/dns-alias.mjs';
import { openTunnel } from '../lib/tunnel.mjs';

const fail = code => Object.assign(new Error(code), { code });

export const FORWARD_PORTS = Object.freeze([443, 5432, 6543]);

export function createEnclaveNetwork({ tunnelBridgePort = 5001, bridgeHost = '127.0.0.1', openTunnelImpl = openTunnel, log = () => {}, forwardPorts = FORWARD_PORTS } = {}) {
  // Production uses the same local and remote port. Tests may listen on an
  // unprivileged local port while still asking the tunnel for a real,
  // allowlisted service port (for example 15432 locally -> 5432 remotely).
  const routes = forwardPorts.map(entry => {
    const route = typeof entry === 'number'
      ? { listenPort: entry, remotePort: entry }
      : { listenPort: entry?.listenPort, remotePort: entry?.remotePort ?? entry?.listenPort };
    if (!Number.isSafeInteger(route.listenPort) || route.listenPort < 1 || route.listenPort > 65535
      || !Number.isSafeInteger(route.remotePort) || route.remotePort < 1 || route.remotePort > 65535) {
      throw fail('bad_forward_port');
    }
    return route;
  });
  const aliases = createAliasAllocator();

  const dns = createUdpSocket('udp4');
  dns.on('message', (packet, remote) => {
    try {
      const query = parseDnsQuery(packet);
      const alias = query.qtype === 1 ? aliases.aliasFor(query.name) : '127.1.0.1';
      dns.send(buildDnsResponse(packet, alias), remote.port, remote.address);
    } catch { /* malformed query: no answer, resolver times out */ }
  });

  const forwarders = routes.map(({ remotePort: port }) => createTcpServer(async socket => {
    // Which alias was dialed decides the real hostname; unknown aliases have
    // no hostname to ask for and are dropped. DNS runs before any dial, so a
    // connection to an unaliased loopback is a bug or an attack, never data.
    const hostname = aliases.nameFor(socket.localAddress);
    if (!hostname) { socket.destroy(); return; }
    try {
      const upstream = await openTunnelImpl({ bridgeHost, bridgePort: tunnelBridgePort, host: hostname, port });
      socket.pipe(upstream);
      upstream.pipe(socket);
      const closeBoth = () => { socket.destroy(); upstream.destroy(); };
      socket.on('error', closeBoth);
      socket.once('close', closeBoth);
      upstream.on('error', closeBoth);
      upstream.once('close', closeBoth);
    } catch (error) {
      log({ event: 'forward_failed', code: typeof error?.code === 'string' ? error.code : 'unknown' });
      socket.destroy();
    }
  }));

  return {
    aliases,
    dns,
    forwarders,
    async start({ dnsPort = 53 } = {}) {
      await new Promise((resolve, reject) => { dns.once('error', reject); dns.bind(dnsPort, '127.0.0.1', resolve); });
      await Promise.all(routes.map(({ listenPort }, index) => new Promise((resolve, reject) => {
        forwarders[index].once('error', reject);
        forwarders[index].listen(listenPort, '0.0.0.0', resolve);
      })));
    },
    async stop() {
      for (const server of forwarders) server.closeAllConnections?.();
      await Promise.all(forwarders.map(server => new Promise(resolve => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
      })));
      await new Promise((resolve) => {
        try { dns.close(resolve); } catch { resolve(); }
      });
    },
  };
}

/** One-shot sanity used by the supervisor before the job secret is opened. */
export async function assertTunnelUp({ tunnelBridgePort = 5001, bridgeHost = '127.0.0.1', connectImpl = connect } = {}) {
  await new Promise((resolve, reject) => {
    const socket = connectImpl({ host: bridgeHost, port: tunnelBridgePort });
    socket.once('error', () => reject(fail('tunnel_unavailable')));
    socket.once('connect', () => { socket.destroy(); resolve(); });
  });
}
