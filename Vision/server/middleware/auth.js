'use strict';

const crypto = require('crypto');
const env = require('../config/env');

const SESSION_COOKIE_NAME = 'vision_session';
// In-memory revocation set for active process + stateless expiry check
const revokedJtis = new Set();

let googleClient = null;
function getGoogleOAuthClient() {
  if (!googleClient) {
    const { OAuth2Client } = require('google-auth-library');
    googleClient = new OAuth2Client(env.GOOGLE_CLIENT_ID);
  }
  return googleClient;
}

/**
 * Verifies a Google Identity Services ID token (signature, issuer, audience, expiry, email_verified).
 */
async function verifyGoogleIdToken(idToken) {
  if (!env.isGoogleConfigured) {
    const err = new Error('Google Sign-In is not configured on this server (missing GOOGLE_CLIENT_ID).');
    err.status = 503;
    throw err;
  }
  if (!idToken || typeof idToken !== 'string') {
    const err = new Error('Missing Google identity credential.');
    err.status = 400;
    throw err;
  }

  const ticket = await getGoogleOAuthClient().verifyIdToken({
    idToken,
    audience: env.GOOGLE_CLIENT_ID,
  });
  const payload = ticket.getPayload();
  if (!payload || !payload.sub) {
    const err = new Error('Invalid Google token payload.');
    err.status = 401;
    throw err;
  }
  if (payload.iss !== 'accounts.google.com' && payload.iss !== 'https://accounts.google.com') {
    const err = new Error('Invalid Google token issuer.');
    err.status = 401;
    throw err;
  }
  if (!payload.email || payload.email_verified !== true) {
    const err = new Error('A verified Google email address is required.');
    err.status = 403;
    throw err;
  }

  return {
    sub: payload.sub, // Stable Google Subject Identifier
    email: payload.email.toLowerCase(),
    name: payload.name || payload.email.split('@')[0],
    picture: payload.picture || null,
  };
}

function signSessionToken(userPayload, ttlSeconds = env.SESSION_TTL_SECONDS) {
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomBytes(12).toString('hex');
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({
      sub: userPayload.sub,
      email: userPayload.email,
      name: userPayload.name,
      picture: userPayload.picture || null,
      jti,
      iat: now,
      exp: now + ttlSeconds,
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', env.SESSION_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', env.SESSION_SECRET).update(`${header}.${body}`).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed.sub || (parsed.exp && Math.floor(Date.now() / 1000) > parsed.exp)) return null;
    if (parsed.jti && revokedJtis.has(parsed.jti)) return null;
    return parsed;
  } catch (_) {
    return null;
  }
}

function revokeSessionToken(token) {
  const decoded = verifySessionToken(token);
  if (decoded && decoded.jti) revokedJtis.add(decoded.jti);
}

function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: env.IS_PROD,
    sameSite: 'lax',
    maxAge: env.SESSION_TTL_SECONDS * 1000,
    path: '/',
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: env.IS_PROD,
    sameSite: 'lax',
    path: '/',
  });
}

function optionalAuth(req, _res, next) {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (token) {
    const decoded = verifySessionToken(token);
    if (decoded) req.user = decoded;
  }
  next();
}

function requireAuth(req, res, next) {
  optionalAuth(req, res, () => {
    if (!req.user || !req.user.sub) {
      return res.status(401).json({ error: 'Please sign in with Google to access this resource.' });
    }
    return next();
  });
}

// CSRF protection for state-changing requests authenticated via cookies
function verifyCsrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  const requestedWith = req.headers['x-requested-with'];
  if (requestedWith === 'VISION-App') return next();
  if (origin && (origin === env.PUBLIC_BASE_URL || env.CORS_ORIGIN.split(',').includes(origin))) return next();
  return res.status(403).json({ error: 'CSRF validation failed.' });
}

// Password hashing strictly for optional password-protected QR AccessPolicies (NOT user login)
function hashAccessPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyAccessPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, key] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(derived, 'hex'));
}

module.exports = {
  SESSION_COOKIE_NAME,
  verifyGoogleIdToken,
  signSessionToken,
  verifySessionToken,
  revokeSessionToken,
  setSessionCookie,
  clearSessionCookie,
  optionalAuth,
  requireAuth,
  verifyCsrf,
  hashAccessPassword,
  verifyAccessPassword,
};
