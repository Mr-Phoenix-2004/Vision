'use strict';

const path = require('path');
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const env = require('./config/env');
const { storage } = require('./storage');
const { securityHeaders, createRateLimiter, errorHandler } = require('./middleware/security');
const { verifyCsrf } = require('./middleware/auth');

const authRoutes = require('./routes/auth');
const uploadRoutes = require('./routes/uploads');
const qrRoutes = require('./routes/qr');
const recipientRoutes = require('./routes/recipient');
const analyticsRoutes = require('./routes/analytics');

function createApp() {
  const app = express();
  app.set('trust proxy', 1);

  app.use(securityHeaders);
  app.use(cors({ origin: env.CORS_ORIGIN === '*' ? true : env.CORS_ORIGIN.split(','), credentials: true }));
  app.use(cookieParser());
  app.use(express.json({ limit: '5mb' }));
  app.use('/api', createRateLimiter({ windowMs: env.RATE_LIMIT_WINDOW_MS, max: env.RATE_LIMIT_MAX_REQUESTS }));

  // Database-free health check (verifies Cloudflare R2 + Google Auth configuration)
  app.get('/api/health', async (_req, res) => {
    const r2 = await storage.health();
    const ok = r2.status === 'ok';
    res.status(ok ? 200 : 503).json({
      service: 'VISION 2.0',
      architecture: 'database-free-r2-json',
      status: ok ? 'healthy' : 'degraded',
      uptimeSeconds: Math.floor(process.uptime()),
      storage: r2,
      googleAuth: { configured: env.isGoogleConfigured },
      timestamp: new Date().toISOString(),
    });
  });

  // Public recipient routes (no CSRF cookie gate needed for public GET/unlock)
  app.use('/api/v', recipientRoutes);

  // Authenticated & state-changing routes with CSRF protection
  app.use('/api/auth', authRoutes);
  app.use('/api/uploads', verifyCsrf, uploadRoutes);
  app.use('/api/qr', verifyCsrf, qrRoutes);
  app.use('/api/analytics', analyticsRoutes);

  // Serve VISION 2.0 frontend from the same Render Web Service domain
  const publicDir = path.join(__dirname, '../public');
  app.use(express.static(publicDir));
  app.get('/v/:slug', (_req, res) => res.sendFile(path.join(publicDir, 'index.html')));
  app.get('*', (_req, res) => res.sendFile(path.join(publicDir, 'index.html')));

  app.use(errorHandler);
  return app;
}

function start() {
  const app = createApp();
  const server = app.listen(env.PORT, () => {
    console.log(`[VISION 2.0] Running at ${env.PUBLIC_BASE_URL} (Database-Free · Storage: Cloudflare R2 · Auth: Google Identity Services)`);
  });

  const shutdown = () => {
    console.log('[VISION 2.0] Shutting down gracefully...');
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  return server;
}

if (require.main === module) {
  start();
}

module.exports = { createApp, start };
