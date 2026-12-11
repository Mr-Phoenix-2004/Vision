'use strict';

const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const env = require('../config/env');
const { KEYS, metadataStore } = require('../storage/r2MetadataStore');
const { storage, validateFile, inferContentKind } = require('../storage');
const { requireAuth } = require('../middleware/auth');
const { sanitizeText } = require('../middleware/security');

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: env.MAX_FILE_SIZE_BYTES },
});

// Authenticated multi-file upload directly to Cloudflare R2 (zero local disk storage)
router.post('/', requireAuth, upload.array('files', 20), async (req, res, next) => {
  try {
    const files = req.files || [];
    if (!files.length) {
      return res.status(400).json({ error: 'No files were uploaded.' });
    }

    const uploadedItems = [];
    for (const file of files) {
      const check = validateFile(file.originalname, file.size);
      if (!check.ok) {
        return res.status(400).json({ error: `${file.originalname}: ${check.error}` });
      }

      const contentId = `cnt_${crypto.randomBytes(8).toString('hex')}`;
      const saved = await storage.uploadFile(contentId, file.buffer, file.originalname, file.mimetype);
      const exists = await storage.exists(saved.storageKey);
      if (!exists) {
        return res.status(502).json({ error: `Upload verification failed for ${file.originalname}.` });
      }

      const contentDoc = {
        id: contentId,
        ownerGoogleId: req.user.sub,
        kind: inferContentKind(file.originalname, file.mimetype),
        title: sanitizeText(file.originalname, 200),
        originalFileName: file.originalname,
        mimeType: file.mimetype || 'application/octet-stream',
        storageProvider: 'r2',
        storageKey: saved.storageKey,
        sizeBytes: saved.sizeBytes,
        sha256: saved.sha256,
        externalUrl: null,
        textBody: null,
        createdAt: new Date().toISOString(),
      };

      await metadataStore.createRecord(KEYS.contentRecord(contentId), contentDoc);
      uploadedItems.push(contentDoc);
    }

    res.status(201).json({ items: uploadedItems });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
