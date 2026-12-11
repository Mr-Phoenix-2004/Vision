'use strict';

/**
 * VISION 2.0 Verification Test Suite (Database-Free R2 JSON + Google Session Security)
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { KEYS, R2MetadataStore } = require('../server/storage/r2MetadataStore');
const {
  signSessionToken,
  verifySessionToken,
  revokeSessionToken,
  hashAccessPassword,
  verifyAccessPassword,
} = require('../server/middleware/auth');
const { validateFile, inferContentKind, storage } = require('../server/storage');
const { isValidHttpUrl, generatePublicSlug, detectDeviceCategory } = require('../server/middleware/security');

// In-memory S3/R2 ETag-enforcing mock adapter for unit testing concurrency & CRUD
function createMockR2Adapter() {
  const bucket = new Map();
  let versionCounter = 1;
  return {
    async send(cmd, params) {
      if (cmd === 'PutObjectCommand') {
        const cur = bucket.get(params.Key);
        if (params.IfNoneMatch === '*' && cur) {
          const e = new Error('PreconditionFailed'); e.name = 'PreconditionFailed'; throw e;
        }
        if (params.IfMatch && (!cur || cur.etag !== params.IfMatch)) {
          const e = new Error('PreconditionFailed'); e.name = 'PreconditionFailed'; throw e;
        }
        const etag = `"v${versionCounter++}"`;
        bucket.set(params.Key, { body: String(params.Body), etag });
        return { ETag: etag };
      }
      if (cmd === 'GetObjectCommand') {
        const cur = bucket.get(params.Key);
        if (!cur) { const e = new Error('NoSuchKey'); e.name = 'NoSuchKey'; throw e; }
        return { Body: cur.body, ETag: cur.etag };
      }
      if (cmd === 'DeleteObjectCommand') {
        bucket.delete(params.Key);
        return {};
      }
      if (cmd === 'ListObjectsV2Command') {
        const all = Array.from(bucket.keys()).filter((k) => k.startsWith(params.Prefix || '')).sort();
        const start = params.ContinuationToken ? parseInt(params.ContinuationToken, 10) : 0;
        const slice = all.slice(start, start + (params.MaxKeys || 50));
        const next = start + slice.length < all.length ? String(start + slice.length) : null;
        return { Contents: slice.map((Key) => ({ Key })), IsTruncated: Boolean(next), NextContinuationToken: next };
      }
      throw new Error(`Unsupported mock command: ${cmd}`);
    },
  };
}

async function runTests() {
  console.log('Running VISION 2.0 (Database-Free + Google Auth + R2) verification tests...');

  // 1. Verify ZERO MongoDB/database dependencies in package.json and server/
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8'));
  const bannedDeps = ['mongoose', 'mongodb', 'pg', 'mysql', 'mysql2', 'sqlite3', 'better-sqlite3', 'firebase-admin'];
  for (const dep of bannedDeps) {
    assert.strictEqual(pkg.dependencies[dep], undefined, `Database dependency ${dep} must not exist`);
  }
  assert.strictEqual(fs.existsSync(path.join(__dirname, '../server/db')), false, 'server/db directory must be removed');

  // 2. Session cookie signing, verification, and logout revocation
  const token = signSessionToken({ sub: 'google-sub-12345', email: 'alex@example.com', name: 'Alex' }, 60);
  const decoded = verifySessionToken(token);
  assert.strictEqual(decoded.sub, 'google-sub-12345', 'Google subject ID must decode');
  assert.strictEqual(verifySessionToken(token + 'x'), null, 'Tampered session token must fail');
  revokeSessionToken(token);
  assert.strictEqual(verifySessionToken(token), null, 'Revoked session token must fail after logout');

  // 3. QR Access Policy password hashing
  const pHash = hashAccessPassword('SecretQR2026');
  assert.strictEqual(verifyAccessPassword('SecretQR2026', pHash), true);
  assert.strictEqual(verifyAccessPassword('WrongPass', pHash), false);

  // 4. R2 JSON Metadata CRUD, slug lookup, pagination, and ETag conditional updates
  const store = new R2MetadataStore(createMockR2Adapter());
  const sub = '108234567890123456789';
  const qrId = 'qr_test_01';
  const slug = 'launch-2026';

  await store.createRecord(KEYS.qrRecord(qrId), { id: qrId, slug, ownerGoogleId: sub, title: 'Launch', scanCount: 0, status: 'active', contentType: 'website', folder: 'Marketing', createdAt: '2026-12-11T00:00:00Z' });
  await store.createRecord(KEYS.slugIndex(slug), { slug, qrId, ownerGoogleId: sub });
  await store.updateQRIndex(sub, { id: qrId, slug, title: 'Launch', status: 'active', contentType: 'website', folder: 'Marketing', scanCount: 0, createdAt: '2026-12-11T00:00:00Z' });

  const bySlug = await store.getQRBySlug(slug);
  assert.strictEqual(bySlug.id, qrId, 'getQRBySlug must resolve QR record');

  // ETag conditional update
  const updated = await store.updateRecord(KEYS.qrRecord(qrId), (cur) => ({ ...cur, scanCount: cur.scanCount + 1 }));
  assert.strictEqual(updated.data.scanCount, 1);

  // User index search & pagination
  const listed = await store.findUserQRs(sub, { q: 'launch', page: 1, pageSize: 10 });
  assert.strictEqual(listed.total, 1);

  // Partitioned monthly scan analytics
  await store.recordScanEvent(qrId, { eventType: 'scan', deviceCategory: 'mobile', referrer: 'https://vision.example.com' });
  const ym = new Date().toISOString().slice(0, 7);
  const analyticsRec = await store.getRecord(KEYS.scanAnalytics(qrId, ym));
  assert.strictEqual(analyticsRec.data.totals.scans, 1);
  assert.strictEqual(analyticsRec.data.devices.mobile, 1);

  // List pagination
  const keysPage = await store.listRecords('vision-data/', { maxKeys: 2 });
  assert.strictEqual(keysPage.keys.length, 2);
  assert.strictEqual(keysPage.isTruncated, true);

  // Delete record
  await store.deleteRecord(KEYS.qrRecord(qrId));
  assert.strictEqual(await store.getRecord(KEYS.qrRecord(qrId)), null);

  // 5. File validation & signed download token
  assert.strictEqual(validateFile('photo.png', 2048).ok, true);
  assert.strictEqual(validateFile('payload.exe', 2048).ok, false);
  assert.strictEqual(inferContentKind('video.mp4', 'video/mp4'), 'video');
  const dlTok = storage.signDownloadToken('cnt_abc', 120);
  assert.strictEqual(storage.verifyDownloadToken(dlTok, 'cnt_abc'), true);
  assert.strictEqual(storage.verifyDownloadToken(dlTok, 'cnt_other'), false);
  assert.strictEqual(isValidHttpUrl('https://vision.example.com'), true);
  assert.strictEqual(isValidHttpUrl('javascript:alert(1)'), false);
  assert.strictEqual(generatePublicSlug('Brand Kit 2026'), 'brandkit2026');
  assert.strictEqual(detectDeviceCategory('iPhone Mobile'), 'mobile');

  console.log('All VISION 2.0 database-free & Google Auth verification tests passed!');
}

runTests().catch((err) => {
  console.error('Test failure:', err);
  process.exit(1);
});
