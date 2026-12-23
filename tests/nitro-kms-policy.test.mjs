import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = path => readFile(new URL(`../cloud/nitro/terraform/${path}`, import.meta.url), 'utf8');
/** Text of one HCL resource block, up to its closing brace in column 0. */
const block = (source, header) => {
  const start = source.indexOf(header);
  assert.notEqual(start, -1, `${header} exists`);
  return source.slice(start, source.indexOf('\n}\n', start));
};

test('the parent role itself has no KMS permission: only the key policy may grant decrypt', async () => {
  const policy = block((await read('main.tf')).replaceAll('\r', ''), 'resource "aws_iam_role_policy" "parent"');
  assert.doesNotMatch(policy, /kms:/i);
  assert.match(policy, /ReadBuildArtifacts/);
});

test('the job key denies decrypt to everyone without a published PCR0', async () => {
  const key = block((await read('region/main.tf')).replaceAll('\r', ''), 'resource "aws_kms_key" "job"');
  const deny = key.slice(key.indexOf('RefuseDecryptOutsideMeasuredEnclaves'));
  assert.match(deny, /Effect\s*=\s*"Deny"/);
  assert.match(deny, /Principal\s*=\s*"\*"/);
  assert.match(deny, /"kms:Decrypt", "kms:ReEncryptFrom"/);
  // The IfExists form or a positive operator would let a request without attestation through.
  assert.match(deny, /StringNotEqualsIgnoreCase = \{\s*"kms:RecipientAttestation:PCR0" = var\.allowed_pcr0/);
});

test('the schedule bundle key denies GenerateDataKey and Decrypt outside measured PCR0 enclaves', async () => {
  const key = block((await read('main.tf')).replaceAll('\r', ''), 'resource "aws_kms_key" "schedule"');
  const deny = key.slice(key.indexOf('RefuseScheduleKeyOutsideMeasuredEnclaves'));
  assert.match(deny, /Effect\s*=\s*"Deny"/);
  assert.match(deny, /Principal\s*=\s*"\*"/);
  assert.match(deny, /"kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:ReEncryptFrom"/);
  assert.match(deny, /StringNotEqualsIgnoreCase = \{\s*"kms:RecipientAttestation:PCR0" = var\.allowed_pcr0/);
});
