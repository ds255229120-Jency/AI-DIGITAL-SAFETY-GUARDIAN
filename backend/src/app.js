/**
 * backend/src/app.js
 * ----------------------------------------------------------------------------
 * Builds the Express application:
 *   /api/...  JSON REST API (used by the mobile app and the dashboard)
 *   /         web dashboard (static files in backend/public)
 *
 * Because the dashboard is served by the same server, it calls the API with
 * RELATIVE paths ("/api/stats/summary") – this works unchanged on localhost
 * and in production with no configuration.
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const path = require('path');
const { securityHeaders, cors, notFound, errorHandler } = require('./middleware');
const engine = require('../../engine');

/**
 * createApp()
 * @returns {import('express').Express} configured app (not yet listening)
 */
function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1); // correct client IPs behind Render/Railway/NGINX proxies

  app.use(securityHeaders);
  app.use(cors);
  app.use(express.json({ limit: '1mb' }));

  // Health check used by hosting platforms and by the "verify deployment" steps
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', service: 'digital-safety-guardian', engineVersion: engine.ENGINE_VERSION, time: new Date().toISOString(), uptimeSeconds: Math.round(process.uptime()) });
  });

  app.use('/api/auth', require('./routes/auth'));
  app.use('/api/devices', require('./routes/devices'));
  app.use('/api/analyze', require('./routes/analyze'));
  app.use('/api/threats', require('./routes/threats'));
  app.use('/api/stats', require('./routes/stats'));
  app.use('/api/model', require('./routes/model'));
  app.use('/api', notFound);

  // Web dashboard
  const publicDir = path.join(__dirname, '..', 'public');
  app.use(express.static(publicDir, { maxAge: '1h', index: 'index.html' }));
  // Single-page app fallback: any other GET returns the dashboard
  app.get('/{*splat}', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));

  app.use(errorHandler);
  return app;
}

module.exports = { createApp };
