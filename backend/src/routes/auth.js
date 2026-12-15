/**
 * backend/src/routes/auth.js
 * ----------------------------------------------------------------------------
 * Module 1 – User Registration and Authentication + profile management.
 *
 *   POST   /api/auth/register        create account, returns {token, user}
 *   POST   /api/auth/login           returns {token, user}
 *   GET    /api/auth/me              current user profile
 *   PATCH  /api/auth/me              update name / privacy settings
 *   POST   /api/auth/change-password
 *   DELETE /api/auth/me              delete account AND all synced data
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const db = require('../db/store');
const { hashPassword, verifyPassword, signToken, publicUser } = require('../utils/security');
const { HttpError, str, email: emailField } = require('../utils/validate');
const { requireAuth, rateLimit } = require('../middleware');

const router = express.Router();
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30 });

const DEFAULT_SETTINGS = {
  syncEnabled: true, // send threat metadata to the dashboard
  shareSnippets: false, // also send a redacted text snippet
  retentionDays: 90, // auto-delete synced history after N days
};

/**
 * POST /api/auth/register
 * Body: {name, email, password}
 */
router.post('/register', authLimiter, async (req, res) => {
  const name = str(req.body.name, { field: 'name', required: true, min: 2, max: 80 });
  const email = emailField(req.body.email);
  const password = str(req.body.password, { field: 'password', required: true, min: 8, max: 200 });
  if (db.users.findOne((u) => u.email === email)) throw new HttpError(409, 'An account with this email already exists.');
  const user = await db.users.insert({ name, email, passwordHash: await hashPassword(password), settings: { ...DEFAULT_SETTINGS } });
  res.status(201).json({ token: signToken({ sub: user.id, email }), user: publicUser(user) });
});

/**
 * POST /api/auth/login
 * Body: {email, password}. Same error for unknown email and wrong password
 * so attackers cannot discover which emails are registered.
 */
router.post('/login', authLimiter, async (req, res) => {
  const email = emailField(req.body.email);
  const password = str(req.body.password, { field: 'password', required: true, max: 200 });
  const user = db.users.findOne((u) => u.email === email);
  if (!user || !(await verifyPassword(password, user.passwordHash))) throw new HttpError(401, 'Incorrect email or password.');
  await db.users.update(user.id, { lastLoginAt: new Date().toISOString() });
  res.json({ token: signToken({ sub: user.id, email }), user: publicUser(user) });
});

/** GET /api/auth/me – the logged-in user's profile. */
router.get('/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

/**
 * PATCH /api/auth/me
 * Body: {name?, settings?: {syncEnabled?, shareSnippets?, retentionDays?}}
 */
router.patch('/me', requireAuth, async (req, res) => {
  const changes = {};
  if (req.body.name !== undefined) changes.name = str(req.body.name, { field: 'name', required: true, min: 2, max: 80 });
  if (req.body.settings && typeof req.body.settings === 'object') {
    const s = { ...DEFAULT_SETTINGS, ...req.user.settings };
    if (typeof req.body.settings.syncEnabled === 'boolean') s.syncEnabled = req.body.settings.syncEnabled;
    if (typeof req.body.settings.shareSnippets === 'boolean') s.shareSnippets = req.body.settings.shareSnippets;
    if (Number.isInteger(req.body.settings.retentionDays)) s.retentionDays = Math.min(3650, Math.max(1, req.body.settings.retentionDays));
    changes.settings = s;
  }
  const user = await db.users.update(req.user.id, changes);
  res.json({ user: publicUser(user) });
});

/** POST /api/auth/change-password – Body: {currentPassword, newPassword} */
router.post('/change-password', requireAuth, authLimiter, async (req, res) => {
  const current = str(req.body.currentPassword, { field: 'currentPassword', required: true });
  const next = str(req.body.newPassword, { field: 'newPassword', required: true, min: 8, max: 200 });
  if (!(await verifyPassword(current, req.user.passwordHash))) throw new HttpError(401, 'Current password is incorrect.');
  await db.users.update(req.user.id, { passwordHash: await hashPassword(next) });
  res.json({ ok: true });
});

/** DELETE /api/auth/me – removes the account, its devices and its threat history. */
router.delete('/me', requireAuth, async (req, res) => {
  const id = req.user.id;
  await db.threats.remove((t) => t.userId === id);
  await db.devices.remove((d) => d.userId === id);
  await db.users.remove((u) => u.id === id);
  res.json({ ok: true });
});

module.exports = router;
module.exports.DEFAULT_SETTINGS = DEFAULT_SETTINGS;
