/**
 * backend/src/middleware/index.js
 * ----------------------------------------------------------------------------
 * Express middleware written by hand to keep dependencies minimal:
 *   securityHeaders – helmet-like HTTP security headers
 *   cors            – lets the mobile app / allowed web origins call the API
 *   rateLimit       – simple in-memory request limiter per IP
 *   requireAuth     – rejects requests without a valid login token
 *   optionalAuth    – attaches the user if a token is present
 *   notFound/errorHandler – consistent JSON error responses
 * ----------------------------------------------------------------------------
 */
'use strict';

const config = require('../config');
const db = require('../db/store');
const { verifyToken } = require('../utils/security');

/**
 * securityHeaders(req, res, next)
 * Adds headers that protect the dashboard against clickjacking, MIME sniffing
 * and loading scripts from other sites.
 */
function securityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
  );
  if (config.isProduction) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
}

/**
 * cors(req, res, next)
 * Native mobile apps do not need CORS (only browsers enforce it). The
 * dashboard is served from the same origin, so it does not need it either.
 * CORS_ORIGINS lets you allow extra browser origins, e.g. a separately hosted
 * dashboard or the React Native web debugger.
 */
function cors(req, res, next) {
  const origin = req.headers.origin;
  if (origin && (config.corsOrigins.includes(origin) || config.corsOrigins.includes('*'))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
}

/**
 * rateLimit({windowMs, max})
 * Returns middleware allowing at most `max` requests per IP per window.
 * Protects login from password guessing and the analyser from abuse.
 */
function rateLimit({ windowMs = 60000, max = 60 } = {}) {
  const hits = new Map();
  setInterval(() => hits.clear(), windowMs).unref();
  return (req, res, next) => {
    const key = req.ip;
    const n = (hits.get(key) || 0) + 1;
    hits.set(key, n);
    if (n > max) {
      res.setHeader('Retry-After', Math.ceil(windowMs / 1000));
      return res.status(429).json({ error: 'Too many requests. Please wait a minute and try again.' });
    }
    next();
  };
}

/**
 * userFromRequest(req)
 * Reads "Authorization: Bearer <token>" and loads the matching user.
 */
function userFromRequest(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  const payload = token && verifyToken(token);
  if (!payload) return null;
  return db.users.findOne((u) => u.id === payload.sub) || null;
}

/** requireAuth – 401 unless the request carries a valid token. */
function requireAuth(req, res, next) {
  const user = userFromRequest(req);
  if (!user) return res.status(401).json({ error: 'Please log in again (missing or expired session).' });
  req.user = user;
  next();
}

/** optionalAuth – sets req.user when logged in, otherwise continues anonymously. */
function optionalAuth(req, res, next) {
  req.user = userFromRequest(req);
  next();
}

/** notFound – JSON 404 for unknown /api routes. */
function notFound(req, res) {
  res.status(404).json({ error: `API route not found: ${req.method} ${req.originalUrl}` });
}

/**
 * errorHandler(err, req, res, next)
 * Turns thrown errors into JSON. Unknown errors are logged and hidden from
 * the client (no stack traces leak in production).
 */
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Request body is not valid JSON.' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body is too large.' });
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'Something went wrong on the server.' : err.message, details: err.details });
}

module.exports = { securityHeaders, cors, rateLimit, requireAuth, optionalAuth, notFound, errorHandler };
