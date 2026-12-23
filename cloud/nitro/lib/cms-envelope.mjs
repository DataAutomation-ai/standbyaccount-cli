/**
 * Opens the `CiphertextForRecipient` AWS KMS returns to an attested Nitro
 * Enclave. It is NOT a bare RSA ciphertext: KMS answers with an RFC 5652 CMS
 * EnvelopedData (BER, usually indefinite-length) holding
 *   - one KeyTransRecipientInfo: a content key wrapped RSAES-OAEP-SHA-256 to
 *     the public key in the attestation document, and
 *   - the plaintext encrypted AES-256-CBC under that content key.
 * This reads exactly that shape and nothing else; anything unexpected fails
 * closed with one fixed code.
 */
import { createDecipheriv, privateDecrypt, constants as cryptoConstants } from 'node:crypto';

const fail = () => Object.assign(new Error('kms_recipient_envelope_invalid'), { code: 'kms_recipient_envelope_invalid' });

const OID_ENVELOPED_DATA = '2a864886f70d010703'; // 1.2.840.113549.1.7.3
const OID_AES256_CBC = '60864801650304012a'; // 2.16.840.1.101.3.4.1.42
const MAX_DEPTH = 16;

/** One BER element at `offset`: { tagByte, constructed, content | children, end }. */
function readElement(bytes, offset, depth) {
  if (depth > MAX_DEPTH || offset + 2 > bytes.length) throw fail();
  const tagByte = bytes[offset];
  if ((tagByte & 0x1f) === 0x1f) throw fail(); // multi-byte tags never appear here
  const constructed = (tagByte & 0x20) !== 0;
  let cursor = offset + 1;
  const first = bytes[cursor++];
  let length = null; // null = indefinite
  if (first < 0x80) length = first;
  else if (first > 0x80) {
    const count = first & 0x7f;
    if (count > 4 || cursor + count > bytes.length) throw fail();
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[cursor++];
  } else if (!constructed) throw fail(); // indefinite length needs a constructed element

  if (!constructed) {
    if (cursor + length > bytes.length) throw fail();
    return { tagByte, constructed, content: bytes.subarray(cursor, cursor + length), end: cursor + length };
  }
  const children = [];
  if (length === null) {
    for (;;) {
      if (cursor + 2 > bytes.length) throw fail();
      if (bytes[cursor] === 0 && bytes[cursor + 1] === 0) { cursor += 2; break; }
      const child = readElement(bytes, cursor, depth + 1);
      children.push(child);
      cursor = child.end;
    }
    return { tagByte, constructed, children, end: cursor };
  }
  const stop = cursor + length;
  if (stop > bytes.length) throw fail();
  while (cursor < stop) {
    const child = readElement(bytes, cursor, depth + 1);
    children.push(child);
    cursor = child.end;
  }
  if (cursor !== stop) throw fail();
  return { tagByte, constructed, children, end: stop };
}

/** Bytes of an OCTET STRING that may be primitive or split into chunks. */
function octets(element) {
  if (!element) throw fail();
  if (!element.constructed) return Buffer.from(element.content);
  return Buffer.concat(element.children.map(octets));
}

const isSequence = element => element?.tagByte === 0x30;
const hex = element => Buffer.from(element?.content || []).toString('hex');

/** Split a CMS EnvelopedData into its wrapped key, IV and encrypted content. */
export function parseRecipientEnvelope(blob) {
  const bytes = Buffer.from(blob || []);
  const root = readElement(bytes, 0, 0);
  if (!isSequence(root) || root.children.length < 2 || hex(root.children[0]) !== OID_ENVELOPED_DATA) throw fail();
  const wrapper = root.children[1];
  if (wrapper.tagByte !== 0xa0 || !isSequence(wrapper.children?.[0])) throw fail();
  const enveloped = wrapper.children[0].children;
  const recipients = enveloped.find(element => element.tagByte === 0x31);
  const contentInfo = enveloped[enveloped.length - 1];
  if (!recipients || recipients.children.length !== 1 || !isSequence(contentInfo)) throw fail();
  const recipient = recipients.children[0];
  if (!isSequence(recipient) || !recipient.children.length) throw fail();
  const encryptedKeyElement = recipient.children[recipient.children.length - 1];
  if ((encryptedKeyElement.tagByte & 0xdf) !== 0x04) throw fail();
  const encryptedKey = octets(encryptedKeyElement);

  const [, algorithm, encryptedContentElement] = contentInfo.children;
  if (!isSequence(algorithm) || hex(algorithm.children[0]) !== OID_AES256_CBC) throw fail();
  const ivElement = algorithm.children[1];
  if (!ivElement || ivElement.tagByte !== 0x04 || ivElement.content.length !== 16) throw fail();
  // encryptedContent is [0] IMPLICIT OCTET STRING: primitive (0x80) or chunked (0xa0).
  if (!encryptedContentElement || (encryptedContentElement.tagByte & 0xdf) !== 0x80) throw fail();
  const encryptedContent = octets(encryptedContentElement);
  if (!encryptedKey.length || !encryptedContent.length || encryptedContent.length % 16 !== 0) throw fail();
  return { encryptedKey, iv: Buffer.from(ivElement.content), encryptedContent };
}

/** The plaintext KMS sealed to `privateKey` (the key in the attestation document). */
export function openRecipientEnvelope(blob, privateKey) {
  const { encryptedKey, iv, encryptedContent } = parseRecipientEnvelope(blob);
  let contentKey;
  try {
    contentKey = privateDecrypt({ key: privateKey, padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, encryptedKey);
  } catch { throw fail(); }
  try {
    if (contentKey.length !== 32) throw fail();
    const decipher = createDecipheriv('aes-256-cbc', contentKey, iv);
    return Buffer.concat([decipher.update(encryptedContent), decipher.final()]);
  } catch { throw fail(); } finally { contentKey.fill(0); }
}
