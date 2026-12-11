'use strict';

const crypto = require('crypto');
const express = require('express');
const env = require('../config/env');
const { KEYS, metadataStore } = require('../storage/r2MetadataStore');
const { storage } = require('../storage');
const { requireAuth, hashAccessPassword } = require('../middleware/auth');
const { sanitizeText, isValidHttpUrl, generatePublicSlug } = require('../middleware/security');

const router = express.Router();

function summarizeQrForIndex(qr) {
  return {
    id: qr.id,
    slug: qr.slug,
    destinationUrl: qr.destinationUrl,
    title: qr.title,
    contentType: qr.contentType,
    folder: qr.folder,
    status: qr.status,
    visibility: qr.visibility,
    scanCount: qr.scanCount || 0,
    downloadCount: qr.downloadCount || 0,
    createdAt: qr.createdAt,
    updatedAt: qr.updatedAt,
    expiresAt: qr.expiresAt || null,
  };
}

// Create a new VISION QR code owned by the authenticated Google user
router.post('/', requireAuth, async (req, res, next) => {
  try {
    const ownerGoogleId = req.user.sub;
    const {
      contentType = 'website',
      title,
      description = '',
      folder = 'General',
      contentIds = [],
      externalUrl = null,
      textBody = null,
      contactEmail = null,
      contactPhone = null,
      customSlug = null,
      visibility = 'public',
      password = null,
      allowDownload = true,
      viewOnly = false,
      expiresAt = null,
      branding = {},
    } = req.body || {};

    const cleanTitle = sanitizeText(title, 200);
    if (!cleanTitle) return res.status(400).json({ error: 'A title is required.' });
    if (contentType === 'website' && (!externalUrl || !isValidHttpUrl(externalUrl))) {
      return res.status(400).json({ error: 'A valid http:// or https:// website URL is required.' });
    }
    if (visibility === 'password' && (!password || String(password).length < 4)) {
      return res.status(400).json({ error: 'Password-protected QR codes require a password of at least 4 characters.' });
    }

    // Ensure unique slug via R2 slug-index
    let slug = generatePublicSlug(customSlug);
    let existingSlug = await metadataStore.getRecord(KEYS.slugIndex(slug));
    if (existingSlug && customSlug) {
      return res.status(409).json({ error: 'That custom URL slug is already taken.' });
    }
    while (existingSlug) {
      slug = generatePublicSlug();
      existingSlug = await metadataStore.getRecord(KEYS.slugIndex(slug));
    }

    // Verify uploaded content IDs exist in R2 and belong to this user, or create external/text content record
    const finalContentIds = [];
    if (Array.isArray(contentIds) && contentIds.length > 0) {
      for (const cid of contentIds) {
        const cRec = await metadataStore.getRecord(KEYS.contentRecord(cid));
        if (!cRec || cRec.data.ownerGoogleId !== ownerGoogleId) {
          return res.status(403).json({ error: 'Referenced file content not found or unauthorized.' });
        }
        if (cRec.data.storageKey) {
          const exists = await storage.exists(cRec.data.storageKey);
          if (!exists) return res.status(422).json({ error: 'Uploaded file could not be verified in Cloudflare R2.' });
        }
        finalContentIds.push(cid);
      }
    } else {
      const contentId = `cnt_${crypto.randomBytes(8).toString('hex')}`;
      const contentDoc = {
        id: contentId,
        ownerGoogleId,
        kind: contentType,
        title: cleanTitle,
        originalFileName: null,
        mimeType: null,
        storageProvider: 'external',
        storageKey: null,
        sizeBytes: textBody ? Buffer.byteLength(String(textBody), 'utf8') : 0,
        externalUrl: externalUrl ? String(externalUrl).trim() : null,
        textBody: textBody ? String(textBody).slice(0, 50000) : null,
        contactEmail: contactEmail ? sanitizeText(contactEmail, 160) : null,
        contactPhone: contactPhone ? sanitizeText(contactPhone, 60) : null,
        createdAt: new Date().toISOString(),
      };
      await metadataStore.createRecord(KEYS.contentRecord(contentId), contentDoc);
      finalContentIds.push(contentId);
    }

    const now = new Date().toISOString();
    const qrId = `qr_${crypto.randomBytes(8).toString('hex')}`;
    const resolvedVisibility = ['public', 'password', 'private'].includes(visibility) ? visibility : 'public';
    const resolvedExpiry = expiresAt ? new Date(expiresAt).toISOString() : null;

    const policyDoc = {
      qrId,
      ownerGoogleId,
      visibility: resolvedVisibility,
      passwordHash: resolvedVisibility === 'password' ? hashAccessPassword(password) : null,
      allowDownload: Boolean(allowDownload) && !Boolean(viewOnly),
      viewOnly: Boolean(viewOnly),
      expiresAt: resolvedExpiry,
      revoked: false,
      updatedAt: now,
    };

    const qrDoc = {
      id: qrId,
      slug,
      ownerGoogleId,
      contentIds: finalContentIds,
      title: cleanTitle,
      description: sanitizeText(description, 2000),
      contentType: finalContentIds.length > 1 ? 'collection' : contentType,
      folder: sanitizeText(folder, 80) || 'General',
      destinationUrl: `${env.PUBLIC_BASE_URL}/v/${slug}`,
      status: 'active',
      visibility: resolvedVisibility,
      allowDownload: policyDoc.allowDownload,
      viewOnly: policyDoc.viewOnly,
      branding: {
        accentColor: branding.accentColor || '#432568',
        thumbnailUrl: branding.thumbnailUrl || null,
        qrStyle: branding.qrStyle || {},
      },
      scanCount: 0,
      downloadCount: 0,
      abuseReports: 0,
      createdAt: now,
      updatedAt: now,
      expiresAt: resolvedExpiry,
    };

    await metadataStore.createRecord(KEYS.accessPolicy(qrId), policyDoc);
    await metadataStore.createRecord(KEYS.qrRecord(qrId), qrDoc);
    await metadataStore.createRecord(KEYS.slugIndex(slug), { slug, qrId, ownerGoogleId, createdAt: now });
    await metadataStore.updateQRIndex(ownerGoogleId, summarizeQrForIndex(qrDoc));

    res.status(201).json({ qr: qrDoc });
  } catch (err) {
    next(err);
  }
});

// List authenticated user's QR codes from their R2 qr-index.json with search, filter, sort & pagination
router.get('/', requireAuth, async (req, res, next) => {
  try {
    const result = await metadataStore.findUserQRs(req.user.sub, req.query);
    res.json(result);
  } catch (err) {
    next(err);
  }
});

// Update QR metadata, branding, status, or access policy (backend ownership enforced)
router.patch('/:id', requireAuth, async (req, res, next) => {
  try {
    const qrRec = await metadataStore.getRecord(KEYS.qrRecord(req.params.id));
    if (!qrRec) return res.status(404).json({ error: 'QR code not found.' });
    if (qrRec.data.ownerGoogleId !== req.user.sub) {
      return res.status(403).json({ error: 'You do not have permission to modify this QR code.' });
    }

    const now = new Date().toISOString();
    const updatedRes = await metadataStore.updateRecord(KEYS.qrRecord(req.params.id), (qr) => {
      const next = { ...qr, updatedAt: now };
      if (req.body.title !== undefined) next.title = sanitizeText(req.body.title, 200);
      if (req.body.description !== undefined) next.description = sanitizeText(req.body.description, 2000);
      if (req.body.folder !== undefined) next.folder = sanitizeText(req.body.folder, 80);
      if (req.body.status !== undefined && ['active', 'disabled'].includes(req.body.status)) next.status = req.body.status;
      if (req.body.branding !== undefined) next.branding = { ...qr.branding, ...req.body.branding };
      if (req.body.policy?.expiresAt !== undefined) {
        next.expiresAt = req.body.policy.expiresAt ? new Date(req.body.policy.expiresAt).toISOString() : null;
      }
      if (req.body.policy?.visibility) next.visibility = req.body.policy.visibility;
      if (req.body.policy?.allowDownload !== undefined) next.allowDownload = Boolean(req.body.policy.allowDownload);
      if (req.body.policy?.viewOnly !== undefined) next.viewOnly = Boolean(req.body.policy.viewOnly);
      return next;
    });

    if (req.body.policy) {
      await metadataStore.updateRecord(KEYS.accessPolicy(req.params.id), (pol) => ({
        ...pol,
        visibility: req.body.policy.visibility || pol.visibility,
        passwordHash: req.body.policy.password ? hashAccessPassword(req.body.policy.password) : pol.passwordHash,
        allowDownload: req.body.policy.allowDownload !== undefined ? Boolean(req.body.policy.allowDownload) : pol.allowDownload,
        viewOnly: req.body.policy.viewOnly !== undefined ? Boolean(req.body.policy.viewOnly) : pol.viewOnly,
        expiresAt: req.body.policy.expiresAt !== undefined
          ? (req.body.policy.expiresAt ? new Date(req.body.policy.expiresAt).toISOString() : null)
          : pol.expiresAt,
        updatedAt: now,
      }));
    }

    await metadataStore.updateQRIndex(req.user.sub, summarizeQrForIndex(updatedRes.data));
    res.json({ qr: updatedRes.data });
  } catch (err) {
    next(err);
  }
});

// Restore a disabled QR code
router.post('/:id/restore', requireAuth, async (req, res, next) => {
  try {
    const qrRec = await metadataStore.getRecord(KEYS.qrRecord(req.params.id));
    if (!qrRec) return res.status(404).json({ error: 'QR code not found.' });
    if (qrRec.data.ownerGoogleId !== req.user.sub) return res.status(403).json({ error: 'Unauthorized.' });

    const updatedRes = await metadataStore.updateRecord(KEYS.qrRecord(req.params.id), (qr) => ({
      ...qr,
      status: 'active',
      updatedAt: new Date().toISOString(),
    }));
    await metadataStore.updateQRIndex(req.user.sub, summarizeQrForIndex(updatedRes.data));
    res.json({ qr: updatedRes.data });
  } catch (err) {
    next(err);
  }
});

// Dynamic QR content replacement (preserves exact QR slug and destinationUrl)
router.put('/:id/dynamic-content', requireAuth, async (req, res, next) => {
  try {
    const qrRec = await metadataStore.getRecord(KEYS.qrRecord(req.params.id));
    if (!qrRec) return res.status(404).json({ error: 'QR code not found.' });
    if (qrRec.data.ownerGoogleId !== req.user.sub) return res.status(403).json({ error: 'Unauthorized.' });

    const { newContentIds, externalUrl, textBody, contentType } = req.body || {};
    let nextIds = [];

    if (Array.isArray(newContentIds) && newContentIds.length > 0) {
      for (const cid of newContentIds) {
        const cRec = await metadataStore.getRecord(KEYS.contentRecord(cid));
        if (!cRec || cRec.data.ownerGoogleId !== req.user.sub) {
          return res.status(403).json({ error: 'Replacement content unauthorized or missing.' });
        }
        if (cRec.data.storageKey && !(await storage.exists(cRec.data.storageKey))) {
          return res.status(422).json({ error: 'Replacement file missing from R2 storage.' });
        }
        nextIds.push(cid);
      }
    } else {
      if (contentType === 'website' && (!externalUrl || !isValidHttpUrl(externalUrl))) {
        return res.status(400).json({ error: 'Valid destination URL required.' });
      }
      const cid = `cnt_${crypto.randomBytes(8).toString('hex')}`;
      await metadataStore.createRecord(KEYS.contentRecord(cid), {
        id: cid,
        ownerGoogleId: req.user.sub,
        kind: contentType || 'website',
        title: qrRec.data.title,
        storageProvider: 'external',
        storageKey: null,
        externalUrl: externalUrl || null,
        textBody: textBody || null,
        sizeBytes: textBody ? Buffer.byteLength(String(textBody), 'utf8') : 0,
        createdAt: new Date().toISOString(),
      });
      nextIds = [cid];
    }

    const updatedRes = await metadataStore.updateRecord(KEYS.qrRecord(req.params.id), (qr) => ({
      ...qr,
      contentIds: nextIds,
      contentType: nextIds.length > 1 ? 'collection' : (contentType || qr.contentType),
      updatedAt: new Date().toISOString(),
    }));
    await metadataStore.updateQRIndex(req.user.sub, summarizeQrForIndex(updatedRes.data));
    res.json({ qr: updatedRes.data, message: 'Dynamic QR content updated without changing the QR code.' });
  } catch (err) {
    next(err);
  }
});

// Delete QR record, slug-index, access policy, and remove from user's R2 qr-index
router.delete('/:id', requireAuth, async (req, res, next) => {
  try {
    const qrRec = await metadataStore.getRecord(KEYS.qrRecord(req.params.id));
    if (!qrRec) return res.status(404).json({ error: 'QR code not found.' });
    if (qrRec.data.ownerGoogleId !== req.user.sub) return res.status(403).json({ error: 'Unauthorized.' });

    await metadataStore.deleteRecord(KEYS.slugIndex(qrRec.data.slug));
    await metadataStore.deleteRecord(KEYS.accessPolicy(qrRec.data.id));
    await metadataStore.deleteRecord(KEYS.qrRecord(qrRec.data.id));
    await metadataStore.updateQRIndex(req.user.sub, { id: qrRec.data.id }, { remove: true });

    res.json({ deleted: true, id: qrRec.data.id });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
