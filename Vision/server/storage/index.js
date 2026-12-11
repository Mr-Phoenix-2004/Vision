'use strict';

const crypto = require('crypto');
const path = require('path');
const env = require('../config/env');
const { getR2Client, checkR2Health } = require('./r2Client');
const { KEYS } = require('./r2MetadataStore');

const BLOCKED_EXTENSIONS = new Set([
  '.exe', '.bat', '.cmd', '.sh', '.ps1', '.vbs', '.msi', '.dll', '.scr', '.com', '.pif',
]);

const ALLOWED_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.svg', '.avif',
  '.mp4', '.webm', '.mov', '.m4v',
  '.mp3', '.wav', '.ogg', '.m4a', '.flac',
  '.pdf', '.doc', '.docx', '.ppt', '.pptx', '.xls', '.xlsx', '.txt', '.md', '.csv',
  '.zip', '.apk',
]);

function inferContentKind(fileName, mimeType = '') {
  const ext = path.extname(fileName || '').toLowerCase();
  if (ext === '.apk') return 'apk';
  if (ext === '.pdf' || mimeType === 'application/pdf') return 'pdf';
  if (ext === '.zip' || mimeType.includes('zip')) return 'zip';
  if (mimeType.startsWith('image/') || ['.png', '.jpg', '.jpeg', '.webp', '.gif', '.avif'].includes(ext)) return 'image';
  if (mimeType.startsWith('video/') || ['.mp4', '.webm', '.mov'].includes(ext)) return 'video';
  if (mimeType.startsWith('audio/') || ['.mp3', '.wav', '.ogg', '.m4a', '.flac'].includes(ext)) return 'audio';
  if (['.doc', '.docx', '.ppt', '.pptx', '.xls', '.xlsx', '.txt', '.md', '.csv'].includes(ext)) return 'document';
  return 'file';
}

function validateFile(fileName, sizeBytes) {
  const ext = path.extname(fileName || '').toLowerCase();
  if (!ext || BLOCKED_EXTENSIONS.has(ext) || !ALLOWED_EXTENSIONS.has(ext)) {
    return { ok: false, error: `Unsupported or restricted file type (${ext || 'unknown'}).` };
  }
  if (sizeBytes > env.MAX_FILE_SIZE_BYTES) {
    return { ok: false, error: `File exceeds the ${env.MAX_FILE_SIZE_MB} MB upload limit.` };
  }
  return { ok: true };
}

function sanitizeFileName(name) {
  const base = path.basename(name || 'file').replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.slice(0, 140) || 'file';
}

class R2FileStorage {
  async uploadFile(contentId, buffer, originalName, mimeType) {
    const { PutObjectCommand } = require('@aws-sdk/client-s3');
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const safeName = sanitizeFileName(originalName);
    const storageKey = KEYS.uploadedFile(contentId, safeName);

    await getR2Client().send(
      new PutObjectCommand({
        Bucket: env.S3_BUCKET,
        Key: storageKey,
        Body: buffer,
        ContentType: mimeType || 'application/octet-stream',
        Metadata: { sha256 },
      })
    );

    return {
      provider: 'r2',
      storageKey,
      sha256,
      sizeBytes: buffer.length,
    };
  }

  async exists(storageKey) {
    if (!storageKey) return false;
    try {
      const { HeadObjectCommand } = require('@aws-sdk/client-s3');
      await getR2Client().send(new HeadObjectCommand({ Bucket: env.S3_BUCKET, Key: storageKey }));
      return true;
    } catch (_) {
      return false;
    }
  }

  async getObjectStream(storageKey) {
    const { GetObjectCommand } = require('@aws-sdk/client-s3');
    return getR2Client().send(new GetObjectCommand({ Bucket: env.S3_BUCKET, Key: storageKey }));
  }

  async getPresignedDownloadUrl(storageKey, fileName, { download = false, expiresIn = 300 } = {}) {
    const { GetObjectCommand } = require('@aws-sdk/client-s3');
    const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
    const disposition = download
      ? `attachment; filename="${encodeURIComponent(fileName || 'download')}"`
      : 'inline';
    const cmd = new GetObjectCommand({
      Bucket: env.S3_BUCKET,
      Key: storageKey,
      ResponseContentDisposition: disposition,
    });
    return getSignedUrl(getR2Client(), cmd, { expiresIn });
  }

  async deleteFile(storageKey) {
    if (!storageKey) return;
    const { DeleteObjectCommand } = require('@aws-sdk/client-s3');
    await getR2Client().send(new DeleteObjectCommand({ Bucket: env.S3_BUCKET, Key: storageKey })).catch(() => {});
  }

  signDownloadToken(contentId, ttlSeconds = 300) {
    const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
    const payload = `${contentId}.${exp}`;
    const sig = crypto.createHmac('sha256', env.SIGNED_URL_SECRET).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  verifyDownloadToken(token, expectedContentId) {
    if (!token || typeof token !== 'string') return false;
    const parts = token.split('.');
    if (parts.length !== 3) return false;
    const [contentId, expStr, sig] = parts;
    if (contentId !== expectedContentId) return false;
    if (Math.floor(Date.now() / 1000) > parseInt(expStr, 10)) return false;
    const expectedSig = crypto
      .createHmac('sha256', env.SIGNED_URL_SECRET)
      .update(`${contentId}.${expStr}`)
      .digest('base64url');
    if (sig.length !== expectedSig.length) return false;
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig));
  }

  health() {
    return checkR2Health();
  }
}

module.exports = {
  storage: new R2FileStorage(),
  validateFile,
  inferContentKind,
  sanitizeFileName,
};
