import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, publicEncrypt, createCipheriv, createPublicKey, constants as cryptoConstants } from 'node:crypto';
import { openRecipientEnvelope } from '../cloud/nitro/lib/cms-envelope.mjs';
import { DecryptCommand, GenerateDataKeyCommand } from '@aws-sdk/client-kms';
import { generateRecipientKeyPair, openJobEnvelope, sealJobEnvelope, aesGcmOpen } from '../cloud/nitro/lib/job-envelope.mjs';
import { nitroTokenProvider, requestAttestation, nitroToken } from '../cloud/nitro/enclave/nsm.mjs';
import { parseNitroUserData } from '../src/lib/nitro-attestation.js';

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? Buffer.from([body.length])
    : body.length < 0x100 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
};
const indefinite = (tag, ...parts) => Buffer.concat([Buffer.from([tag, 0x80]), ...parts, Buffer.from([0, 0])]);

/**
 * What real KMS returns as CiphertextForRecipient: a CMS EnvelopedData in
 * BER with indefinite lengths, the content key wrapped RSAES-OAEP-SHA-256
 * and the plaintext under AES-256-CBC, the encrypted content in chunks.
 */
function cmsEnvelope(spki, plaintext, { chunk = 16 } = {}) {
  const contentKey = randomBytes(32);
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', contentKey, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const chunks = [];
  for (let at = 0; at < encrypted.length; at += chunk) chunks.push(der(0x04, encrypted.subarray(at, at + chunk)));
  const wrappedKey = publicEncrypt({ key: spki, padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, contentKey);
  const recipient = der(0x30,
    der(0x02, Buffer.from([2])),
    der(0x80, randomBytes(20)), // [0] subjectKeyIdentifier
    der(0x30, der(0x06, Buffer.from('2a864886f70d010107', 'hex')), der(0x30)), // RSAES-OAEP, parameters not read
    der(0x04, wrappedKey));
  const contentInfo = indefinite(0x30,
    der(0x06, Buffer.from('2a864886f70d010701', 'hex')),
    der(0x30, der(0x06, Buffer.from('60864801650304012a', 'hex')), der(0x04, iv)),
    indefinite(0xa0, ...chunks));
  return indefinite(0x30,
    der(0x06, Buffer.from('2a864886f70d010703', 'hex')),
    indefinite(0xa0, indefinite(0x30, der(0x02, Buffer.from([2])), der(0x31, recipient), contentInfo)));
}

test('KMS recipient envelope: CMS EnvelopedData opens only with the attested key', () => {
  const recipient = generateRecipientKeyPair();
  const spki = createPublicKey({ key: recipient.publicKeyDer, format: 'der', type: 'spki' });
  const dataKey = randomBytes(32);
  assert.deepEqual(openRecipientEnvelope(cmsEnvelope(spki, dataKey), recipient.privateKey), dataKey);
  assert.deepEqual(openRecipientEnvelope(cmsEnvelope(spki, dataKey, { chunk: 4096 }), recipient.privateKey), dataKey);
  const stranger = generateRecipientKeyPair();
  assert.throws(() => openRecipientEnvelope(cmsEnvelope(spki, dataKey), stranger.privateKey), { code: 'kms_recipient_envelope_invalid' });
  // A bare RSA block (what an earlier version expected) and truncated input fail closed.
  const bare = publicEncrypt({ key: spki, padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, dataKey);
  assert.throws(() => openRecipientEnvelope(bare, recipient.privateKey), { code: 'kms_recipient_envelope_invalid' });
  const whole = cmsEnvelope(spki, dataKey);
  assert.throws(() => openRecipientEnvelope(whole.subarray(0, whole.length - 9), recipient.privateKey), { code: 'kms_recipient_envelope_invalid' });
});

/** Fake KMS that behaves like the real recipient flow: it only hands the
 *  data key back encrypted to the public key inside the attestation doc. */
function fakeKms() {
  const wrapped = new Map();
  return {
    async send(command) {
      if (command instanceof GenerateDataKeyCommand) {
        const dek = randomBytes(32);
        const blob = randomBytes(24);
        wrapped.set(blob.toString('hex'), dek);
        return { Plaintext: dek, CiphertextBlob: blob };
      }
      if (command instanceof DecryptCommand) {
        const { CiphertextBlob, Recipient } = command.input;
        assert.ok(Recipient?.AttestationDocument, 'decrypt must carry an attestation document');
        assert.equal(Recipient.KeyEncryptionAlgorithm, 'RSAES_OAEP_SHA_256');
        this.lastAttestation = Buffer.from(Recipient.AttestationDocument).toString('utf8');
        const dek = wrapped.get(Buffer.from(CiphertextBlob).toString('hex'));
        assert.ok(dek, 'unknown wrapped key');
        // The test's "attestation document" carries the recipient SPKI after a marker.
        const spki = createPublicKey({ key: Buffer.from(Recipient.AttestationDocument.subarray(4)), format: 'der', type: 'spki' });
        return { CiphertextForRecipient: cmsEnvelope(spki, dek) };
      }
      throw new Error('unexpected command');
    },
  };
}

test('job envelope: sealed by launcher KMS key, opened only via attested recipient decrypt', async () => {
  const kms = fakeKms();
  const secret = JSON.stringify({ version: 1, jobId: 'cp-test1', jobToken: 'x'.repeat(40) });
  const envelope = await sealJobEnvelope({ kms, keyId: 'job-key-1', jobId: 'cp-test1', secretText: secret });
  assert.ok(!JSON.stringify(envelope).includes('jobToken'), 'envelope carries no plaintext secret');
  const recipient = generateRecipientKeyPair();
  const fakeDoc = Buffer.concat([Buffer.from('NSM1'), recipient.publicKeyDer]);
  const opened = await openJobEnvelope({ kms, envelope, attestationDocument: fakeDoc, privateKey: recipient.privateKey });
  assert.equal(opened, secret);
  // A different RSA key (a different enclave image/process) cannot open it.
  const stranger = generateRecipientKeyPair();
  await assert.rejects(openJobEnvelope({ kms, envelope, attestationDocument: Buffer.concat([Buffer.from('NSM1'), stranger.publicKeyDer]), privateKey: recipient.privateKey }));
  // Tampering with the job binding (AAD) fails closed.
  assert.throws(() => aesGcmOpen(envelope, randomBytes(32), 'cp-other'));
});

test('nsm token provider: packs audience+nonces into signed user_data and prefixes the token', async () => {
  let seen;
  const provider = nitroTokenProvider({
    requestAttestationImpl: async ({ nonce, userData }) => {
      seen = { nonce, userData: parseNitroUserData(userData) };
      return new Uint8Array([1, 2, 3, 250]);
    },
  });
  const token = await provider('https://standbyaccount.com/key-handoff', ['aa11', 'bb22']);
  assert.equal(token, nitroToken(new Uint8Array([1, 2, 3, 250])));
  assert.deepEqual(seen.userData, { aud: 'https://standbyaccount.com/key-handoff', nonces: ['aa11', 'bb22'] });
  assert.equal(seen.nonce.length, 32);
});

test('nsm helper contract: stdin JSON in, base64 document out, failure is coded', async () => {
  const ok = await requestAttestation({ nonce: new Uint8Array([1]) }, {
    execFileImpl: (path, args, opts, callback) => {
      const child = { stdin: { end(json) { assert.equal(JSON.parse(json).nonce_b64, 'AQ=='); callback(null, Buffer.from('docbytes').toString('base64')); } } };
      return child;
    },
  });
  assert.equal(Buffer.from(ok).toString(), 'docbytes');
  await assert.rejects(
    requestAttestation({}, { execFileImpl: (path, args, opts, callback) => ({ stdin: { end: () => callback(new Error('no nsm')) } }) }),
    /attestation_unavailable/,
  );
});
