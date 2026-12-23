/**
 * In-enclave DNS aliasing -- how the EXISTING copier runs unchanged with
 * no network of its own.
 *
 * A tiny DNS responder inside the enclave answers every A query with a
 * unique loopback alias (127.1.0.1, 127.1.0.2, ...) and remembers which
 * hostname each alias stands for. TCP forwarders listen on the copy ports
 * (443/5432/6543) on all interfaces; when a connection lands, the local
 * address identifies the alias, hence the original hostname, and the
 * forwarder opens a CONNECT tunnel to the parent for that hostname.
 * Hostnames in URLs and TLS SNI/certificate checks never change -- only
 * name resolution is redirected -- so Node fetch, pg, and psql need no
 * proxy support and no code changes. /etc/resolv.conf in the enclave
 * image points at 127.0.0.1 (see enclave/Dockerfile notes).
 */

const fail = code => Object.assign(new Error(code), { code });

/** Parse the first question of a DNS query packet. */
export function parseDnsQuery(packet) {
  if (!Buffer.isBuffer(packet) || packet.length < 12) throw fail('bad_dns_packet');
  const id = packet.readUInt16BE(0);
  const qdcount = packet.readUInt16BE(4);
  if (qdcount < 1) throw fail('bad_dns_packet');
  let offset = 12;
  const labels = [];
  for (;;) {
    if (offset >= packet.length) throw fail('bad_dns_packet');
    const length = packet[offset];
    if (length === 0) { offset += 1; break; }
    if (length > 63 || offset + 1 + length > packet.length) throw fail('bad_dns_packet');
    labels.push(packet.subarray(offset + 1, offset + 1 + length).toString('utf8'));
    offset += 1 + length;
    if (labels.join('.').length > 253) throw fail('bad_dns_packet');
  }
  if (offset + 4 > packet.length) throw fail('bad_dns_packet');
  const qtype = packet.readUInt16BE(offset);
  const qclass = packet.readUInt16BE(offset + 2);
  return { id, name: labels.join('.').toLowerCase(), qtype, qclass, questionEnd: offset + 4 };
}

/** Build a response: one A answer for A queries, empty NOERROR otherwise. */
export function buildDnsResponse(packet, aliasIp) {
  const query = parseDnsQuery(packet);
  const question = packet.subarray(12, query.questionEnd);
  const answerCount = query.qtype === 1 ? 1 : 0;
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.id, 0);
  header.writeUInt16BE(0x8180, 2); // QR + RD + RA, NOERROR
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answerCount, 6);
  if (!answerCount) return Buffer.concat([header, question]);
  const ip = aliasIp.split('.').map(Number);
  if (ip.length !== 4 || ip.some(part => !Number.isInteger(part) || part < 0 || part > 255)) throw fail('bad_alias_ip');
  const answer = Buffer.alloc(16);
  answer.writeUInt16BE(0xc00c, 0); // name pointer to question
  answer.writeUInt16BE(1, 2); // A
  answer.writeUInt16BE(query.qclass, 4);
  answer.writeUInt32BE(1, 6); // TTL 1s: aliases are per-run, never cacheable elsewhere
  answer.writeUInt16BE(4, 10);
  Buffer.from(ip).copy(answer, 12);
  return Buffer.concat([header, question, answer]);
}

/** Stable hostname <-> loopback alias allocation for one enclave run. */
export function createAliasAllocator() {
  const byName = new Map();
  const byIp = new Map();
  let next = 1;
  return {
    aliasFor(name) {
      const key = String(name || '').trim().toLowerCase().replace(/\.$/, '');
      if (!key) throw fail('bad_dns_name');
      if (byName.has(key)) return byName.get(key);
      if (next > 65000) throw fail('alias_exhausted');
      const ip = `127.1.${Math.floor(next / 250)}.${next % 250 + 1}`;
      next += 1;
      byName.set(key, ip);
      byIp.set(ip, key);
      return ip;
    },
    nameFor(ip) { return byIp.get(ip) || null; },
    get size() { return byName.size; },
  };
}
