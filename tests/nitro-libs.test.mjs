import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { readFileSync } from 'node:fs';
import { createAllowlist, hostsFromUrls } from '../cloud/nitro/lib/allowlist.mjs';
import { createTunnelServer, openTunnel, parseConnectLine } from '../cloud/nitro/lib/tunnel.mjs';
import { encodeControlFrame, createControlDecoder } from '../cloud/nitro/lib/control.mjs';
import { buildDnsResponse, createAliasAllocator, parseDnsQuery } from '../cloud/nitro/lib/dns-alias.mjs';
import { cborDecode, cborEncode } from '../src/lib/nitro-cbor.js';
import { NITRO_ROOT_G1_SHA256, parseAttestationDocument, sha256Hex, splitCertificate, verifyCertificateChain, verifyNitroAttestation } from '../src/lib/nitro-attestation.js';

const listen = server => new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

test('allowlist: Supabase/KMS/vault hosts in-region pass, everything else refused', () => {
  const isAllowed = createAllowlist({ exactHosts: ['standbyaccount.com'], region: 'us-east-1' });
  assert.equal(isAllowed('abcdefghijklmnopqrst.supabase.co', 443), true);
  assert.equal(isAllowed('aws-0-us-east-1.pooler.supabase.com', 6543), true);
  assert.equal(isAllowed('kms.us-east-1.amazonaws.com', 443), true);
  assert.equal(isAllowed('kms.eu-west-1.amazonaws.com', 443), false, 'KMS is regional');
  assert.equal(isAllowed('standbyaccount.com', 443), true, 'manifest exact host');
  assert.equal(isAllowed('evil.example.com', 443), false);
  assert.equal(isAllowed('169.254.169.254', 443), false, 'metadata IP literal refused');
  assert.equal(isAllowed('abcdefghijklmnopqrst.supabase.co', 22), false, 'ssh port refused');
  assert.deepEqual(hostsFromUrls(['https://StandbyAccount.com/x', 'postgres://u@aws-0-us-east-1.pooler.supabase.com:6543/db', 'junk']), ['standbyaccount.com', 'aws-0-us-east-1.pooler.supabase.com']);
});

test('tunnel: CONNECT gate enforces allowlist and pipes payload both ways', async () => {
  const echo = createServer(socket => socket.pipe(socket));
  const echoPort = await listen(echo);
  const isAllowed = (host, port) => host === 'db.example.test' && port === 5432;
  const tunnel = createTunnelServer({ isAllowed, dial: async () => {
    const { connect } = await import('node:net');
    return connect({ host: '127.0.0.1', port: echoPort });
  } });
  const bridgePort = await listen(tunnel);
  try {
    await assert.rejects(openTunnel({ bridgePort, host: 'evil.test', port: 443 }), /host_not_allowed/);
    const socket = await openTunnel({ bridgePort, host: 'db.example.test', port: 5432 });
    const echoed = new Promise(resolve => socket.once('data', chunk => resolve(chunk.toString())));
    socket.write('hello-enclave');
    assert.equal(await echoed, 'hello-enclave');
    socket.destroy();
    assert.deepEqual(parseConnectLine('CONNECT a.b:443'), { host: 'a.b', port: 443 });
    assert.throws(() => parseConnectLine('CONNECT a.b:99999'), /bad_connect_line/);
  } finally { tunnel.close(); echo.close(); }
});

test('control frames: fragmented and batched messages decode; bad types throw', () => {
  const decode = createControlDecoder();
  const a = encodeControlFrame({ type: 'progress', jobId: 'cp-1', phase: 'db_copy' });
  const b = encodeControlFrame({ type: 'finished', jobId: 'cp-1' });
  const joined = Buffer.concat([a, b]);
  let messages = [];
  for (const byte of joined) messages.push(...decode(Buffer.from([byte])));
  assert.deepEqual(messages.map(m => m.type), ['progress', 'finished']);
  assert.throws(() => encodeControlFrame({ type: 'shell' }), /bad_control_type/);
  const bad = createControlDecoder();
  assert.throws(() => bad(Buffer.from([0xff, 0xff, 0xff, 0xff, 1])), /bad_control_frame_length/);
});

test('dns alias: A queries get per-run loopback aliases, stable per hostname', () => {
  // Build a minimal DNS A query for db.example.test
  const labels = ['db', 'example', 'test'];
  const qname = Buffer.concat([...labels.map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])), Buffer.from([0])]);
  const query = Buffer.concat([Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]), qname, Buffer.from([0, 1, 0, 1])]);
  const parsed = parseDnsQuery(query);
  assert.equal(parsed.name, 'db.example.test');
  const aliases = createAliasAllocator();
  const first = aliases.aliasFor(parsed.name);
  assert.equal(aliases.aliasFor('DB.example.test.'), first, 'same hostname, same alias');
  assert.notEqual(aliases.aliasFor('other.test'), first);
  assert.equal(aliases.nameFor(first), 'db.example.test');
  const response = buildDnsResponse(query, first);
  assert.equal(response.readUInt16BE(6), 1, 'one answer');
  assert.equal([...response.subarray(response.length - 4)].join('.'), first);
});

test('cbor: roundtrip of the attestation-shaped subset, junk rejected', () => {
  const value = new Map([['pcrs', new Map([[0, new Uint8Array([1, 2, 3])]])], ['timestamp', 1766000000000], ['ok', true], ['none', null]]);
  const back = cborDecode(cborEncode(value));
  assert.equal(back.get('timestamp'), 1766000000000);
  assert.deepEqual([...back.get('pcrs').get(0)], [1, 2, 3]);
  assert.throws(() => cborDecode(new Uint8Array([0xff])), /bad_cbor/);
  assert.throws(() => cborDecode(new Uint8Array([0x41])), /bad_cbor/, 'truncated byte string');
});

const rootDer = () => Buffer.from(readFileSync(new URL('../cloud/nitro/aws-nitro-root-g1.pem', import.meta.url), 'utf8').replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');

test('nitro root: pinned fingerprint matches the shipped AWS root certificate', async () => {
  const der = rootDer();
  assert.equal(await sha256Hex(der), NITRO_ROOT_G1_SHA256);
  const parts = splitCertificate(new Uint8Array(der));
  assert.ok(parts.spkiBytes.length > 50 && parts.tbsBytes.length > 50);
});

test('certificate chain: AWS root verifies itself; a wrong root is refused', async () => {
  const der = new Uint8Array(rootDer());
  await verifyCertificateChain({ certificate: der, cabundle: [der] }); // root is self-signed: real P-384 check
  await assert.rejects(
    verifyCertificateChain({ certificate: der, cabundle: [der], rootFingerprintSha256: '00'.repeat(32) }),
    /unpinned_root/,
  );
});

test('attestation policy: stale docs, wrong nonce and wrong PCR0 refuse before any trust', async () => {
  const der = new Uint8Array(rootDer());
  const nonce = new Uint8Array([9, 9, 9, 9]);
  const payload = cborEncode(new Map([
    ['module_id', 'i-test'], ['digest', 'SHA384'], ['timestamp', 1766000000000],
    ['pcrs', new Map([[0, new Uint8Array(48).fill(7)]])],
    ['certificate', der], ['cabundle', [der]], ['nonce', nonce],
  ]));
  const cose = cborEncode([new Uint8Array([0xa1, 0x01, 0x25]), new Map(), payload, new Uint8Array(96)]);
  const parsed = parseAttestationDocument(cose);
  assert.equal(parsed.pcrs[0], '07'.repeat(48));
  const base = { expectedPcrs: { 0: '07'.repeat(48) }, nonce, now: 1766000000000 + 1000 };
  await assert.rejects(verifyNitroAttestation(cose, { ...base, now: 1766000000000 + 10 * 60 * 1000 }), /attestation_stale/);
  await assert.rejects(verifyNitroAttestation(cose, { ...base, nonce: new Uint8Array([1]) }), /attestation_nonce_mismatch/);
  await assert.rejects(verifyNitroAttestation(cose, { ...base, expectedPcrs: { 0: '00'.repeat(48) } }), /pcr_mismatch/);
  await assert.rejects(verifyNitroAttestation(cose, base), /bad_attestation_signature/, 'fabricated signature must not pass a real chain');
});
