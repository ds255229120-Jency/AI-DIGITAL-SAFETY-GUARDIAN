/**
 * backend/src/server.js
 * ----------------------------------------------------------------------------
 * Entry point: starts the HTTP server, runs the daily retention clean-up and
 * shuts down gracefully (finishing pending database writes) on SIGTERM.
 * ----------------------------------------------------------------------------
 */
'use strict';

const config = require('./config');
const { createApp } = require('./app');
const db = require('./db/store');

/**
 * applyRetention()
 * Deletes synced history older than each user's retentionDays setting
 * (privacy: data is not kept forever).
 */
async function applyRetention() {
  const users = db.users.all();
  let removed = 0;
  for (const u of users) {
    const days = (u.settings && u.settings.retentionDays) || 90;
    const cutoff = Date.now() - days * 86400000;
    removed += await db.threats.remove((t) => t.userId === u.id && Date.parse(t.detectedAt) < cutoff);
  }
  if (removed) console.log(`Retention: removed ${removed} old records`);
}

const app = createApp();
const server = app.listen(config.port, '0.0.0.0', () => {
  console.log(`AI Digital Safety Guardian API listening on http://localhost:${config.port}`);
  console.log(`Dashboard: http://localhost:${config.port}/   Health: http://localhost:${config.port}/api/health`);
  console.log(`Database file: ${db.FILE}`);
  if (!config.isProduction && config.jwtSecret.startsWith('dev-only')) console.warn('Warning: using the development JWT secret. Set JWT_SECRET for production.');
});

applyRetention();
setInterval(applyRetention, 24 * 3600 * 1000).unref();

/** shutdown() – stop accepting connections, flush DB writes, exit. */
function shutdown(signal) {
  console.log(`${signal} received, shutting down...`);
  server.close(async () => {
    await db.persist();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
