import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import {
  buildValidationBillOfLading,
  computeDatabaseGrandHash,
  computeFunctionsGrandHash,
  computeStorageGrandHash,
  sanitizeValidationBillOfLading,
} from '../cloud/enclave-job/validation-receipt.mjs';
import {
  decryptSegments,
  encryptFileToPbenc,
  encryptSegments,
  verifyPbencWithMasterKey,
} from '../utility/capsule-stream-crypto.mjs';
import { buildCapsule, openCapsule, verifyCapsuleContents } from '../cloud/runner/capsule-build.mjs';
import { makeCapsule } from '../cloud/enclave-job/capsule-job.mjs';
import { generateRunnerKey, runnerKeyId } from '../src/lib/runner-key.js';
import { formatBillOfLadingText } from '../src/lib/bill-of-lading.js';
import { runValidateCapsuleCommand } from '../utility/cli-parity.mjs';

const sha = text => createHash('sha256').update(text).digest('hex');

test('Edge Functions Grand-Sum SHA-256 is deterministic, order-independent, checks entrypoints, and catches any byte or verifyJwt change', () => {
  const fnA = {
    slug: 'stripe-webhook',
    verifyJwt: false,
    files: [
      { path: 'stripe-webhook/index.ts', bytes: 42, sha256: sha('export default () => new Response("ok")') },
      { path: 'stripe-webhook/helper.ts', bytes: 18, sha256: sha('export const x = 1') },
    ],
  };
  const fnB = {
    slug: 'send-email',
    verifyJwt: true,
    files: [{ path: 'send-email/index.ts', bytes: 30, sha256: sha('console.log("mail")') }],
  };

  const g1 = computeFunctionsGrandHash([fnA, fnB]);
  const g2 = computeFunctionsGrandHash([fnB, { ...fnA, files: [...fnA.files].reverse() }]);
  assert.equal(g1.grandHash, g2.grandHash);
  assert.equal(g1.count, 2);
  assert.equal(g1.fileCount, 3);
  assert.equal(g1.allEntrypointsValid, true);

  // Flipping verifyJwt changes the grand hash
  const gJwtFlipped = computeFunctionsGrandHash([{ ...fnA, verifyJwt: true }, fnB]);
  assert.notEqual(g1.grandHash, gJwtFlipped.grandHash);

  // Changing a single byte of code changes the grand hash
  const gByteChanged = computeFunctionsGrandHash([
    fnA,
    { ...fnB, files: [{ path: 'send-email/index.ts', bytes: 30, sha256: sha('console.log("mail!")') }] },
  ]);
  assert.notEqual(g1.grandHash, gByteChanged.grandHash);

  // Missing entrypoint is flagged
  const gBadEntry = computeFunctionsGrandHash([{ slug: 'broken', verifyJwt: true, files: [{ path: 'broken/README.md', bytes: 10, sha256: sha('hi') }] }]);
  assert.equal(gBadEntry.allEntrypointsValid, false);
  assert.equal(gBadEntry.invalidCount, 1);
});

test('Storage Objects Grand-Sum SHA-256 validates object name, physical size, presence, date sent, and digest', () => {
  const base = [
    { bucket: 'avatars', name: 'u1/photo.webp', size: 12045, present: true, sentAt: '2026-12-26T12:00:00.000Z', sha256: sha('img1') },
    { bucket: 'docs', name: 'invoice.pdf', size: 88210, present: true, sentAt: '2026-12-26T12:05:00.000Z', sha256: sha('pdf1') },
  ];
  const s1 = computeStorageGrandHash(base);
  const s2 = computeStorageGrandHash([...base].reverse());
  assert.equal(s1.grandHash, s2.grandHash);
  assert.equal(s1.count, 2);
  assert.equal(s1.presentCount, 2);
  assert.equal(s1.missingCount, 0);
  assert.equal(s1.totalBytes, 12045 + 88210);

  // Changing object name, physical size, presence, or date sent alters the grand hash
  assert.notEqual(s1.grandHash, computeStorageGrandHash([{ ...base[0], name: 'u1/photo2.webp' }, base[1]]).grandHash);
  assert.notEqual(s1.grandHash, computeStorageGrandHash([{ ...base[0], size: 12046 }, base[1]]).grandHash);
  assert.notEqual(s1.grandHash, computeStorageGrandHash([{ ...base[0], present: false }, base[1]]).grandHash);
  assert.notEqual(s1.grandHash, computeStorageGrandHash([{ ...base[0], sentAt: '2026-12-27T00:00:00.000Z' }, base[1]]).grandHash);
});

test('.pbenc v2 dual-slot encryption lets BOTH the capsule password AND the initial runner master key decrypt all objects', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-dual-key-'));
  try {
    const plainPath = join(dir, 'sample.zip');
    const encPath = join(dir, 'sample.zip.pbenc');
    const payload = Buffer.from('standbyaccount-dual-key-capsule-payload-'.repeat(400), 'utf8');
    await writeFile(plainPath, payload);

    const password = 'correct-horse-battery-staple-99';
    const masterKey = generateRunnerKey();
    const otherMasterKey = generateRunnerKey();

    const enc = await encryptFileToPbenc(plainPath, encPath, password, { masterKey });
    assert.equal(enc.masterKeyWrapped, true);
    assert.equal(enc.plainBytes, payload.length);

    // 1. Decrypt with capsule password
    const pwChunks = [];
    for await (const c of decryptSegments(Readable.from([await (await import('node:fs/promises')).readFile(encPath)]), password)) pwChunks.push(c);
    assert.deepEqual(Buffer.concat(pwChunks), payload);

    // 2. Decrypt with initial runner master key (pbk1_...)
    const mkProof = await verifyPbencWithMasterKey(encPath, masterKey);
    assert.equal(mkProof.plainBytes, payload.length);
    assert.equal(mkProof.plainSha256, enc.plainSha256);

    // 3. Wrong master key fails closed
    await assert.rejects(() => verifyPbencWithMasterKey(encPath, otherMasterKey), err => err?.code === 'capsule_decrypt_failed');

    // 4. V1 (password-only) remains 100% backward compatible
    const v1Bufs = [];
    for await (const c of encryptSegments(Readable.from([payload]), password)) v1Bufs.push(c);
    const v1Plain = [];
    for await (const c of decryptSegments(Readable.from([Buffer.concat(v1Bufs)]), password)) v1Plain.push(c);
    assert.deepEqual(Buffer.concat(v1Plain), payload);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('makeCapsule produces full zero-knowledge Grand Hash Receipt & Validation Bill of Lading + master key unlock + daily manifest dedup', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-bol-e2e-'));
  try {
    const masterKey = generateRunnerKey();
    const masterKeyId = await runnerKeyId(masterKey);
    const password = 'super-secret-capsule-passphrase-2026';
    const ref = 'abcdefghijklmnopqrst';
    const sentAt = '2026-12-26T17:00:00.000Z';

    // Build + validate PG dump BEFORE packaging + zip + encrypt + upload + read-back + master-key verify
    const storedBlobs = new Map();
    const events = [];
    const phases = [];
    let drillCalls = 0;
    const sourceTableCounts = [{ schema: 'public', table: 'users', rows: 42 }];
    const mockDrill = async ({ sourceTableCounts: counts }) => {
      drillCalls += 1;
      events.push('runRestoreDrill');
      const dbHash = computeDatabaseGrandHash(counts);
      return {
        status: 'passed',
        reason: null,
        equal: true,
        tables: dbHash.tables,
        rows: dbHash.rows,
        bytes: 120,
        durationMs: 1450,
        sourceHash: dbHash.grandHash,
        restoredHash: dbHash.grandHash,
        skippedExtensions: [],
      };
    };
    const onPhase = p => { phases.push(p); events.push(`phase:${p}`); };
    const makeOpts = {
      storage: { provider: 'standby-s3', auth: {} },
      password,
      masterKey,
      masterKeyId,
      restoreDrill: true,
      sourceTableCounts,
      stageDir: dir,
      jobId: 'cp-testbol1234',
      route: 'vault-only',
      pcr0: 'a'.repeat(96),
      onPhase,
      upload: async ({ file, name }) => {
        events.push('upload');
        const bytes = await (await import('node:fs/promises')).readFile(file);
        storedBlobs.set(name, bytes);
        return { provider: 'standby-s3', ref: { key: name }, bytes: bytes.length };
      },
      download: async ({ ref: r }) => Readable.from([storedBlobs.get(r.key)]),
      runRestoreDrill: mockDrill,
      build: () => buildCapsule({
        source: { dbUrl: 'postgres://unused', ref },
        stageDir: dir,
        now: new Date(sentAt),
        onPhase,
        options: { restoreDrill: true, sourceTableCounts },
        deps: {
          dumpDatabase: async (_url, out) => {
            events.push('dumpDatabase');
            out.write('CREATE TABLE public.users (id int);\nINSERT INTO public.users VALUES (1);\n');
            out.end();
            return { tables: 1 };
          },
          runRestoreDrill: mockDrill,
          stageStorage: async ({ storageDir }) => {
            events.push('stageStorage');
            await mkdir(join(storageDir, 'avatars'), { recursive: true });
            await writeFile(join(storageDir, 'avatars', 'a.png'), Buffer.from('png-bytes-12345'));
            return {
              index: {
                schemaVersion: 1,
                buckets: [{ id: 'avatars', public: false }],
                objects: [{ bucket: 'avatars', name: 'a.png', size: 15, file: 'avatars/a.png', md5: 'deadbeef', sentAt }],
              },
            };
          },
        },
        storage: {},
        functions: {
          list: async () => [{ slug: 'hello-world', verifyJwt: true }],
          download: async (slug, targetDir) => {
            const fnPath = join(targetDir, 'supabase', 'functions', slug);
            await mkdir(fnPath, { recursive: true });
            await writeFile(join(fnPath, 'index.ts'), 'export default () => new Response("hello");\n');
          },
        },
        secretNames: async () => ['STRIPE_KEY'],
      }),
    };

    const made = await makeCapsule(makeOpts);
    assert.equal(drillCalls, 1, 'PG restore drill must run once inside buildCapsule, not duplicated post-upload');
    assert.equal(made.opened.manifest.validation.restoreDrill.status, 'passed');
    assert.deepEqual(
      phases,
      ['capsule_dump', 'capsule_pg_validate', 'capsule_storage', 'capsule_functions', 'capsule_zip', 'capsule_check', 'capsule_encrypt', 'capsule_upload', 'capsule_verify']
    );
    assert.ok(events.indexOf('dumpDatabase') < events.indexOf('runRestoreDrill'), 'PG dump must finish before PG validation');
    assert.ok(events.indexOf('runRestoreDrill') < events.indexOf('stageStorage'), 'PG validation must finish before staging storage');
    assert.ok(events.indexOf('runRestoreDrill') < events.indexOf('phase:capsule_zip'), 'PG validation must finish before zip packaging');
    assert.ok(events.indexOf('runRestoreDrill') < events.indexOf('upload'), 'PG validation must finish before upload');
    assert.equal(made.public.verified, true);
    assert.equal(made.public.masterKeyVerified, true);
    const bol = made.public.billOfLading;
    assert.ok(bol);
    assert.equal(bol.equal, true);
    assert.equal(bol.grandHash, bol.verifiedGrandHash);
    assert.match(bol.grandHash, /^[0-9a-f]{64}$/);
    assert.deepEqual(
      bol.items.map(i => i.id),
      ['database_sql', 'database_restore_drill', 'edge_functions', 'storage_objects', 'encrypted_capsule', 'master_key_unlock']
    );
    assert.ok(bol.items.every(i => i.equal === true && i.status === 'match'));

    // Zero-knowledge sanitizer keeps everything valid and strips any unknown fields
    const sanitized = sanitizeValidationBillOfLading({ ...bol, secretLeak: 'never-allowed' });
    assert.ok(sanitized);
    assert.equal(sanitized.equal, true);
    assert.equal('secretLeak' in sanitized, false);

    // Operations Certificate (in monorepo) & plain-text Bill of Lading render cleanly with zero private names
    try {
      const { buildOperationsCertificate, formatCertificateEmail } = await import('../netlify/shared/operations-certificate.mjs');
      const cert = buildOperationsCertificate({ jobId: 'cp-testbol1234', route: 'vault-only', outcome: 'match', preflight: { ok: true }, billOfLading: sanitized });
      const email = formatCertificateEmail(cert);
      assert.match(email.text, /GRAND HASH RECEIPT & VALIDATION BILL OF LADING/);
      assert.match(email.text, /EQUAL/);
      assert.doesNotMatch(email.text, /hello-world|avatars\/a\.png|STRIPE_KEY/);
    } catch (e) {
      if (e?.code !== 'ERR_MODULE_NOT_FOUND') throw e;
    }

    const bolText = formatBillOfLadingText(sanitized);
    assert.match(bolText, /EQUAL — ALL VALIDATED LAYERS MATCH/);
    assert.match(bolText, new RegExp(bol.grandHash));

    // Daily manifest deduplication: second backup reuses unchanged Storage object via `previousManifest`
    const prevStorageObjects = made.opened.storage.objects;
    const cap2 = await buildCapsule({
      source: { dbUrl: 'postgres://unused', ref },
      stageDir: dir,
      now: new Date('2026-12-27T17:00:00.000Z'),
      options: { previousManifest: { capsuleName: made.local.name, objects: prevStorageObjects } },
      deps: {
        dumpDatabase: async (_url, out) => { out.write('SELECT 1;\n'); out.end(); return {}; },
        stageStorage: async () => ({
          index: {
            schemaVersion: 1,
            buckets: [{ id: 'avatars', public: false }],
            // No local `file` downloaded because it matched the previous manifest's size + md5!
            objects: [{ bucket: 'avatars', name: 'a.png', size: 15, md5: 'deadbeef', sentAt }],
          },
        }),
      },
      storage: {},
    });
    const opened2 = await openCapsule(cap2.path);
    assert.equal(opened2.storage.reusedCount, 1);
    assert.equal(opened2.storage.objects[0].reusedFrom, made.local.name);
    const verified2 = await verifyCapsuleContents(cap2.path, opened2);
    assert.equal(verified2.storage.grandHash, opened2.manifest.validation.storage.grandHash);
    assert.equal(verified2.storage.missingCount, 0);

    // MIT CLI `standbyaccount validate-capsule` decrypts .pbenc with runner master key and emits full Bill of Lading
    const encCliPath = join(dir, 'cli-test.zip.pbenc');
    await encryptFileToPbenc(made.local.path, encCliPath, password, { masterKey });
    const cliVal = await runValidateCapsuleCommand({
      inPath: encCliPath,
      password: masterKey,
      restoreDrill: true,
      runRestoreDrill: async () => {
        const dbHash = computeDatabaseGrandHash([{ schema: 'public', table: 'users', rows: 42 }]);
        return { status: 'passed', reason: null, equal: true, tables: 1, rows: 42, bytes: 80, durationMs: 500, sourceHash: dbHash.grandHash, restoredHash: dbHash.grandHash, skippedExtensions: [] };
      },
    });
    assert.equal(cliVal.ok, true);
    assert.equal(cliVal.billOfLading.equal, true);
    assert.match(cliVal.text, /GRAND HASH RECEIPT & VALIDATION BILL OF LADING/);

    await cap2.cleanup();
    await made.local.cleanup();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('pre-package PG validation fails closed BEFORE storage staging, zip packaging, or uploading a single byte', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-pg-fail-prepkg-'));
  try {
    let stageStorageCalled = false;
    let uploadCalled = false;
    const phases = [];
    const onPhase = p => phases.push(p);

    await assert.rejects(
      () => makeCapsule({
        storage: { provider: 'standby-s3', auth: {} },
        password: 'super-secret-capsule-passphrase-2026',
        restoreDrill: true,
        stageDir: dir,
        jobId: 'cp-testfailprepkg',
        route: 'vault-only',
        onPhase,
        upload: async () => { uploadCalled = true; throw new Error('must never upload'); },
        download: async () => { throw new Error('must never download'); },
        build: () => buildCapsule({
          source: { dbUrl: 'postgres://unused', ref: 'abcdefghijklmnopqrst' },
          stageDir: dir,
          onPhase,
          options: { restoreDrill: true },
          deps: {
            dumpDatabase: async (_url, out) => {
              out.write('BROKEN SQL SYNTAX ;;;;\n');
              out.end();
              return { tables: 0 };
            },
            runRestoreDrill: async () => ({
              status: 'failed',
              reason: 'pg_drill_failed',
              equal: false,
              tables: 0,
              rows: 0,
              bytes: 23,
              durationMs: 120,
              sourceHash: null,
              restoredHash: null,
              skippedExtensions: [],
            }),
            stageStorage: async () => { stageStorageCalled = true; throw new Error('must never stage storage'); },
          },
          storage: {},
        }),
      }),
      err => err?.code === 'capsule_restore_drill_failed'
    );

    assert.deepEqual(phases, ['capsule_dump', 'capsule_pg_validate']);
    assert.equal(stageStorageCalled, false);
    assert.equal(uploadCalled, false);

    // Progress UI (in monorepo) displays PG validation phase cleanly
    try {
      const { progressRows } = await import('../src/lib/copy-progress.js');
      const rows = progressRows({ phase: 'capsule_pg_validate' });
      assert.equal(rows.find(r => r.label === 'Database')?.text, 'Validating PG dump…');
      assert.equal(rows.find(r => r.label === 'Objects')?.text, 'Not started');
      assert.equal(rows.find(r => r.label === 'Capsule')?.text, 'Not started');
    } catch (e) {
      if (e?.code !== 'ERR_MODULE_NOT_FOUND') throw e;
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
