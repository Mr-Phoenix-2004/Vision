'use strict';

const crypto = require('crypto');

function securityHeaders(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=()');
  next();
}

function createRateLimiter({ windowMs = 900000, max = 120 } = {}) {
  const hits = new Map();
  return (req, res, next) => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || now > entry.resetAt) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    entry.count += 1;
    if (entry.count > max) {
      return res.status(429).json({ error: 'Too many requests. Please slow down and try again shortly.' });
    }
    return next();
  };
}

function sanitizeText(str, maxLen = 500) {
  if (typeof str !== 'string') return '';
  return str.replace(/[<>]/g, '').trim().slice(0, maxLen);
}

function isValidHttpUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function generatePublicSlug(preferred) {
  if (preferred) {
    const clean = String(preferred).toLowerCase().replace(/[^a-z0-9-_]/g, '').slice(0, 48);
    if (clean.length >= 3) return clean;
  }
  return crypto.randomBytes(5).toString('base64url');
}

function detectDeviceCategory(userAgent = '') {
  const ua = userAgent.toLowerCase();
  if (/ipad|tablet|playbook|silk/.test(ua)) return 'tablet';
  if (/mobile|iphone|ipod|android.*mobile|windows phone/.test(ua)) return 'mobile';
  if (ua.length > 0) return 'desktop';
  return 'unknown';
}

function errorHandler(err, _req, res, _next) {
  const status = err.status || 500;
  console.error('[VISION Error]', err.message);
  res.status(status).json({
    error: status >= 500 ? 'An unexpected server error occurred. Please try again.' : err.message,
  });
}

module.exports = {
  securityHeaders,
  createRateLimiter,
  sanitizeText,
  isValidHttpUrl,
  generatePublicSlug,
  detectDeviceCategory,
  errorHandler,
};
