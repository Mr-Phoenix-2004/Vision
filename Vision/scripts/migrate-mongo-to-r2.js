'use strict';

/**
 * VISION 2.0 Safe Migration Utility: Export JSON Backup -> Cloudflare R2
 *
 * Usage:
 *   1. Before removing your old MongoDB Atlas cluster, export each collection using mongoexport:
 *        mongoexport --uri="$OLD_MONGODB_URI" --collection=qrcodes --jsonArray --out=export/qrcodes.json
 *        mongoexport --uri="$OLD_MONGODB_URI" --collection=contents --jsonArray --out=export/contents.json
 *        mongoexport --uri="$OLD_MONGODB_URI" --collection=accesspolicies --jsonArray --out=export/accesspolicies.json
 *   2. Set your Cloudflare R2 environment variables in .env.
 *   3. Run:
 *        node scripts/migrate-mongo-to-r2.js ./export
 *
 * Preserves all existing QR IDs, slugs, and destination URLs without requiring MongoDB in package.json.
 */

const fs = require('fs');
const path = require('path');
const { KEYS, metadataStore } = require('../server/storage/r2MetadataStore');

function readJsonArray(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  return Array.isArray(raw) ? raw : [];
}

async function migrate(exportDir) {
  const absDir = path.resolve(exportDir || './export');
  if (!fs.existsSync(absDir)) {
    console.error(`[Migration] Export directory not found: ${absDir}`);
    process.exit(1);
  }

  const contents = readJsonArray(path.join(absDir, 'contents.json'));
  const policies = readJsonArray(path.join(absDir, 'accesspolicies.json'));
  const qrs = readJsonArray(path.join(absDir, 'qrcodes.json'));

  console.log(`[Migration] Found ${contents.length} contents, ${policies.length} policies, ${qrs.length} QR codes.`);

  for (const c of contents) {
    const id = c.id || String(c._id);
    await metadataStore.createRecord(KEYS.contentRecord(id), { ...c, id }, { overwrite: true });
  }

  const policyById = new Map(policies.map((p) => [p.id || String(p._id), p]));

  let verifiedCount = 0;
  for (const qr of qrs) {
    const qrId = qr.id || String(qr._id);
    const ownerGoogleId = qr.ownerGoogleId || qr.ownerId || 'migrated-legacy-owner';
    const contentIds = Array.isArray(qr.contentIds) ? qr.contentIds : qr.contentId ? [qr.contentId] : [];

    const qrRecord = {
      id: qrId,
      slug: qr.slug,
      ownerGoogleId,
      contentIds,
      title: qr.title,
      description: qr.description || '',
      contentType: qr.contentType || 'website',
      folder: qr.folder || 'General',
      destinationUrl: qr.destinationUrl,
      status: qr.status || 'active',
      visibility: qr.visibility || 'public',
      branding: qr.branding || {},
      scanCount: qr.scanCount || 0,
      downloadCount: qr.downloadCount || 0,
      createdAt: qr.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      expiresAt: qr.expiresAt || null,
    };

    const pol = policyById.get(qr.accessPolicyId) || {
      qrId,
      ownerGoogleId,
      visibility: qrRecord.visibility,
      passwordHash: null,
      allowDownload: true,
      viewOnly: false,
      expiresAt: qrRecord.expiresAt,
      revoked: false,
      updatedAt: new Date().toISOString(),
    };

    await metadataStore.createRecord(KEYS.accessPolicy(qrId), { ...pol, qrId }, { overwrite: true });
    await metadataStore.createRecord(KEYS.qrRecord(qrId), qrRecord, { overwrite: true });
    await metadataStore.createRecord(KEYS.slugIndex(qr.slug), { slug: qr.slug, qrId, ownerGoogleId }, { overwrite: true });
    await metadataStore.updateQRIndex(ownerGoogleId, {
      id: qrId,
      slug: qr.slug,
      destinationUrl: qr.destinationUrl,
      title: qr.title,
      contentType: qrRecord.contentType,
      folder: qrRecord.folder,
      status: qrRecord.status,
      scanCount: qrRecord.scanCount,
      createdAt: qrRecord.createdAt,
      expiresAt: qrRecord.expiresAt,
    });

    // Verify slug lookup round-trip
    const verified = await metadataStore.getQRBySlug(qr.slug);
    if (!verified || verified.id !== qrId) {
      throw new Error(`Verification failed for migrated QR slug: ${qr.slug}`);
    }
    verifiedCount += 1;
  }

  console.log(`[Migration] Completed and verified ${verifiedCount}/${qrs.length} QR destinations in Cloudflare R2.`);
}

if (require.main === module) {
  migrate(process.argv[2]).catch((err) => {
    console.error('[Migration] Error:', err);
    process.exit(1);
  });
}

module.exports = { migrate };
