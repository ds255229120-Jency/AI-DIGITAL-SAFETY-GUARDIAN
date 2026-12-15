/**
 * backend/src/utils/security.js
 * ----------------------------------------------------------------------------
 * Password hashing and login tokens using only Node's built-in "crypto".
 *   - Passwords: scrypt with a random salt (memory-hard, resists GPU cracking).
 *   - Tokens: standard JWT (HS256) so any JWT tool can inspect them.
 * ----------------------------------------------------------------------------
 */
'use strict';

const crypto = require('crypto');
const config = require('../config');

/**
 * hashPassword(password)
 * @returns {Promise<string>} "scrypt$<salt>$<hash>"
 */
function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, 64, (err, key) => (err ? reject(err) : resolve(`scrypt$${salt}$${key.toString('hex')}`)));
  });
}

/**
 * verifyPassword(password, stored)
 * Constant-time comparison so attackers cannot learn anything from timing.
 * @returns {Promise<boolean>}
 */
function verifyPassword(password, stored) {
  return new Promise((resolve) => {
    const [, salt, hash] = String(stored).split('$');
    if (!salt || !hash) return resolve(false);
    crypto.scrypt(password, salt, 64, (err, key) => {
      if (err) return resolve(false);
      const expected = Buffer.from(hash, 'hex');
      resolve(expected.length === key.length && crypto.timingSafeEqual(expected, key));
    });
  });
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');

/**
 * signToken(payload)
 * Creates a JWT that expires after TOKEN_TTL_HOURS.
 * @param {{sub:string, email:string}} payload
 * @returns {string} token
 */
function signToken(payload) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + config.tokenTtlHours * 3600 }));
  const sig = crypto.createHmac('sha256', config.jwtSecret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

/**
 * verifyToken(token)
 * Checks the signature and expiry.
 * @returns {object|null} payload, or null if invalid / expired
 */
function verifyToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', config.jwtSecret).update(`${header}.${body}`).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

/**
 * publicUser(user)
 * Removes the password hash before a user object is sent to a client.
 */
function publicUser(user) {
  if (!user) return null;
  const { passwordHash, ...rest } = user;
  return rest;
}

module.exports = { hashPassword, verifyPassword, signToken, verifyToken, publicUser };
