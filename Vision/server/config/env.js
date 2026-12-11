'use strict';

const crypto = require('crypto');

try {
  require('dotenv').config();
} catch (_) {
  // Environment variables injected by Render or container runtime
}

const NODE_ENV = process.env.NODE_ENV || 'development';
const PORT = parseInt(process.env.PORT || '10000', 10);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const CORS_ORIGIN = process.env.CORS_ORIGIN || PUBLIC_BASE_URL;

const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SIGNED_URL_SECRET = process.env.SIGNED_URL_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_SECONDS = parseInt(process.env.SESSION_TTL_SECONDS || String(7 * 86400), 10);

const STORAGE_PROVIDER = (process.env.STORAGE_PROVIDER || 'r2').toLowerCase();
const S3_BUCKET = (process.env.S3_BUCKET || '').trim();
const S3_REGION = (process.env.S3_REGION || 'auto').trim();
const S3_ENDPOINT = (process.env.S3_ENDPOINT || '').trim();
const S3_ACCESS_KEY_ID = (process.env.S3_ACCESS_KEY_ID || '').trim();
const S3_SECRET_ACCESS_KEY = (process.env.S3_SECRET_ACCESS_KEY || '').trim();
const MAX_FILE_SIZE_MB = parseInt(process.env.MAX_FILE_SIZE_MB || '100', 10);

const RATE_LIMIT_WINDOW_MS = parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10);
const RATE_LIMIT_MAX_REQUESTS = parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '150', 10);

const isR2Configured = Boolean(S3_BUCKET && S3_ENDPOINT && S3_ACCESS_KEY_ID && S3_SECRET_ACCESS_KEY);
const isGoogleConfigured = Boolean(GOOGLE_CLIENT_ID);

if (NODE_ENV === 'production') {
  if (!process.env.SESSION_SECRET) console.warn('[VISION] Warning: SESSION_SECRET is not set.');
  if (!isGoogleConfigured) console.warn('[VISION] Warning: GOOGLE_CLIENT_ID is not set.');
  if (!isR2Configured) console.warn('[VISION] Warning: Cloudflare R2 credentials are incomplete.');
}

module.exports = {
  NODE_ENV,
  IS_PROD: NODE_ENV === 'production',
  PORT,
  PUBLIC_BASE_URL,
  CORS_ORIGIN,
  GOOGLE_CLIENT_ID,
  SESSION_SECRET,
  SIGNED_URL_SECRET,
  SESSION_TTL_SECONDS,
  STORAGE_PROVIDER,
  S3_BUCKET,
  S3_REGION,
  S3_ENDPOINT,
  S3_ACCESS_KEY_ID,
  S3_SECRET_ACCESS_KEY,
  MAX_FILE_SIZE_MB,
  MAX_FILE_SIZE_BYTES: MAX_FILE_SIZE_MB * 1024 * 1024,
  RATE_LIMIT_WINDOW_MS,
  RATE_LIMIT_MAX_REQUESTS,
  isR2Configured,
  isGoogleConfigured,
};
