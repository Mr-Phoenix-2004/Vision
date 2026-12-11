'use strict';

const express = require('express');
const { KEYS, metadataStore } = require('../storage/r2MetadataStore');
const { storage } = require('../storage');
const { optionalAuth, verifyAccessPassword } = require('../middleware/auth');
const { detectDeviceCategory } = require('../middleware/security');

const router = express.Router();

async function buildRecipientPayload(qr, policy) {
  const items = [];
  for (const cid of qr.contentIds || []) {
    const cRec = await metadataStore.getRecord(KEYS.contentRecord(cid));
    if (!cRec) continue;
    const c = cRec.data;
    const token = c.storageKey ? storage.signDownloadToken(c.id, 600) : null;
    items.push({
      id: c.id,
      kind: c.kind,
      title: c.title,
      originalFileName: c.originalFileName,
      mimeType: c.mimeType,
      sizeBytes: c.sizeBytes,
      externalUrl: c.externalUrl,
      textBody: c.textBody,
      contactEmail: c.contactEmail || null,
      contactPhone: c.contactPhone || null,
      createdAt: c.createdAt,
      streamUrl: token ? `/api/v/${qr.slug}/media/${c.id}?token=${encodeURIComponent(token)}` : null,
      downloadUrl:
        token && policy.allowDownload && !policy.viewOnly
          ? `/api/v/${qr.slug}/media/${c.id}?token=${encodeURIComponent(token)}&download=1`
          : null,
      securityNotice:
        c.kind === 'apk'
          ? 'Unverified Android APK package. Only install applications from sources you trust.'
          : null,
    });
  }

  return {
    id: qr.id,
    slug: qr.slug,
    title: qr.title,
    description: qr.description,
    contentType: qr.contentType,
    branding: qr.branding,
    createdAt: qr.createdAt,
    allowDownload: Boolean(policy.allowDownload) && !Boolean(policy.viewOnly),
    viewOnly: Boolean(policy.viewOnly),
    items,
  };
}

// Public recipient viewer (NO Google login required for public/password QR codes)
router.get('/:slug', optionalAuth, async (req, res, next) => {
  try {
    const qr = await metadataStore.getQRBySlug(req.params.slug);
    if (!qr) return res.status(404).json({ code: 'NOT_FOUND', error: 'Content not found.' });
    if (qr.status === 'disabled') return res.status(410).json({ code: 'DISABLED', error: 'This QR code has been disabled by its owner.' });

    const polRec = await metadataStore.getRecord(KEYS.accessPolicy(qr.id));
    const policy = polRec?.data;
    if (!policy || policy.revoked) return res.status(410).json({ code: 'DISABLED', error: 'Access has been revoked.' });
    if (policy.expiresAt && new Date(policy.expiresAt).getTime() < Date.now()) {
      return res.status(410).json({ code: 'EXPIRED', error: 'This VISION QR code has expired.' });
    }
    if (policy.visibility === 'private' && (!req.user || req.user.sub !== qr.ownerGoogleId)) {
      return res.status(403).json({ code: 'PRIVATE', error: 'This private destination requires owner authorization.' });
    }
    if (policy.visibility === 'password') {
      return res.status(401).json({
        code: 'PASSWORD_REQUIRED',
        title: qr.title,
        branding: qr.branding,
        error: 'Password required to unlock this destination.',
      });
    }

    const deviceCategory = detectDeviceCategory(req.headers['user-agent']);
    await metadataStore.recordScanEvent(qr.id, {
      eventType: 'scan',
      deviceCategory,
      referrer: req.headers.referer || '',
    });
    const updatedQr = await metadataStore.updateRecord(KEYS.qrRecord(qr.id), (cur) => ({
      ...cur,
      scanCount: (cur.scanCount || 0) + 1,
    }));
    if (updatedQr?.data?.ownerGoogleId) {
      await metadataStore.updateRecord(KEYS.userQrIndex(updatedQr.data.ownerGoogleId), (idx) => {
        if (!idx?.items) return idx;
        return {
          ...idx,
          items: idx.items.map((it) => (it.id === qr.id ? { ...it, scanCount: updatedQr.data.scanCount } : it)),
        };
      });
    }

    const payload = await buildRecipientPayload(qr, policy);
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

// Password-protected destination unlock
router.post('/:slug/unlock', async (req, res, next) => {
  try {
    const qr = await metadataStore.getQRBySlug(req.params.slug);
    if (!qr) return res.status(404).json({ code: 'NOT_FOUND', error: 'Content not found.' });
    const polRec = await metadataStore.getRecord(KEYS.accessPolicy(qr.id));
    const policy = polRec?.data;
    if (!policy || policy.visibility !== 'password') {
      return res.status(400).json({ error: 'This QR code is not password protected.' });
    }
    if (!verifyAccessPassword(req.body?.password || '', policy.passwordHash)) {
      return res.status(401).json({ code: 'INVALID_PASSWORD', error: 'Incorrect password.' });
    }

    await metadataStore.recordScanEvent(qr.id, {
      eventType: 'scan',
      deviceCategory: detectDeviceCategory(req.headers['user-agent']),
      referrer: req.headers.referer || '',
    });
    const payload = await buildRecipientPayload(qr, policy);
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

// Stream or redirect via short-lived R2 presigned URL with server-side permission enforcement
router.get('/:slug/media/:contentId', async (req, res, next) => {
  try {
    const { slug, contentId } = req.params;
    const { token, download } = req.query;

    if (!storage.verifyDownloadToken(token, contentId)) {
      return res.status(403).json({ error: 'Invalid or expired media access token.' });
    }

    const qr = await metadataStore.getQRBySlug(slug);
    if (!qr || qr.status === 'disabled') return res.status(410).json({ error: 'Destination unavailable.' });
    const polRec = await metadataStore.getRecord(KEYS.accessPolicy(qr.id));
    const policy = polRec?.data;
    if (!policy || (policy.expiresAt && new Date(policy.expiresAt).getTime() < Date.now())) {
      return res.status(410).json({ error: 'Destination expired.' });
    }
    if (download === '1' && (!policy.allowDownload || policy.viewOnly)) {
      return res.status(403).json({ error: 'Downloads are disabled for this content.' });
    }

    const cRec = await metadataStore.getRecord(KEYS.contentRecord(contentId));
    if (!cRec || !cRec.data.storageKey) return res.status(404).json({ error: 'File not found.' });

    if (download === '1') {
      await metadataStore.recordScanEvent(qr.id, {
        eventType: 'download',
        deviceCategory: detectDeviceCategory(req.headers['user-agent']),
      });
    }

    const forceDownload = download === '1' || cRec.data.mimeType === 'text/html' || cRec.data.kind === 'apk';
    const presignedUrl = await storage.getPresignedDownloadUrl(cRec.data.storageKey, cRec.data.originalFileName, {
      download: forceDownload,
      expiresIn: 180,
    });
    return res.redirect(302, presignedUrl);
  } catch (err) {
    next(err);
  }
});

// Abuse report
router.post('/:slug/report', async (req, res, next) => {
  try {
    const qr = await metadataStore.getQRBySlug(req.params.slug);
    if (!qr) return res.status(404).json({ error: 'QR code not found.' });
    await metadataStore.updateRecord(KEYS.qrRecord(qr.id), (cur) => ({
      ...cur,
      abuseReports: (cur.abuseReports || 0) + 1,
    }));
    res.json({ reported: true, message: 'Abuse report recorded for review.' });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
