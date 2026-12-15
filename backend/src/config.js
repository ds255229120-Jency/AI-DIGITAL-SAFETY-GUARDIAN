/**
 * backend/src/config.js
 * ----------------------------------------------------------------------------
 * Central configuration. Reads environment variables (and backend/.env when
 * present, using Node's built-in loader – no "dotenv" dependency needed).
 * ----------------------------------------------------------------------------
 */
'use strict';

const path = require('path');
const fs = require('fs');

// Load backend/.env for local development if it exists.
const envFile = path.join(__dirname, '..', '.env');
if (fs.existsSync(envFile) && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile(envFile);
}

const isProduction = process.env.NODE_ENV === 'production';

const config = {
  isProduction,
  port: Number(process.env.PORT) || 4000,
  jwtSecret: process.env.JWT_SECRET || 'dev-only-insecure-secret-change-me',
  tokenTtlHours: Number(process.env.TOKEN_TTL_HOURS) || 168,
  dataDir: path.resolve(path.join(__dirname, '..'), process.env.DATA_DIR || './data'),
  corsOrigins: (process.env.CORS_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),
  googleSafeBrowsingKey: process.env.GOOGLE_SAFE_BROWSING_KEY || '',
  urlhausAuthKey: process.env.URLHAUS_AUTH_KEY || '',
};

// Refuse to start in production with the default secret: anyone could forge logins.
if (isProduction && (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32)) {
  console.error('FATAL: set JWT_SECRET (at least 32 characters) in production.');
  process.exit(1);
}

module.exports = config;
