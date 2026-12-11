'use strict';

const express = require('express');
const env = require('../config/env');
const { KEYS, metadataStore } = require('../storage/r2MetadataStore');
const {
  SESSION_COOKIE_NAME,
  verifyGoogleIdToken,
  signSessionToken,
  revokeSessionToken,
  setSessionCookie,
  clearSessionCookie,
  requireAuth,
} = require('../middleware/auth');

const router = express.Router();

// Exposes ONLY the public Google Web Client ID to the browser (never secrets)
router.get('/config', (_req, res) => {
  res.json({
    googleClientId: env.GOOGLE_CLIENT_ID || null,
    configured: env.isGoogleConfigured,
  });
});

// Verify Google Identity Services ID token & establish secure HTTP-only cookie session
router.post('/google', async (req, res, next) => {
  try {
    const { credential } = req.body || {};
    const verified = await verifyGoogleIdToken(credential);
    const now = new Date().toISOString();

    const profileRes = await metadataStore.updateRecord(
      KEYS.userProfile(verified.sub),
      (existing) => ({
        googleSub: verified.sub,
        email: verified.email,
        name: verified.name,
        picture: verified.picture,
        folders: existing?.folders || ['General', 'Marketing', 'Media', 'Documents'],
        createdAt: existing?.createdAt || now,
        lastLoginAt: now,
      }),
      { createIfMissing: true, defaultValue: null }
    );

    const sessionToken = signSessionToken(verified);
    setSessionCookie(res, sessionToken);

    res.json({
      authenticated: true,
      user: profileRes.data,
    });
  } catch (err) {
    next(err);
  }
});

// Restore active session from HTTP-only cookie
router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const profileRec = await metadataStore.getRecord(KEYS.userProfile(req.user.sub));
    const user = profileRec?.data || {
      googleSub: req.user.sub,
      email: req.user.email,
      name: req.user.name,
      picture: req.user.picture,
      folders: ['General', 'Marketing', 'Media', 'Documents'],
    };
    res.json({ authenticated: true, user });
  } catch (err) {
    next(err);
  }
});

// Revoke server session & clear HTTP-only cookie
router.post('/logout', (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (token) revokeSessionToken(token);
  clearSessionCookie(res);
  res.json({ authenticated: false, message: 'Signed out cleanly.' });
});

module.exports = router;
