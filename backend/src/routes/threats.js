/**
 * backend/src/routes/threats.js
 * ----------------------------------------------------------------------------
 * Module 8/9 – user-approved detection history.
 *
 *   POST   /api/threats/sync     phone uploads detections (metadata only by default)
 *   GET    /api/threats          list with filters + pagination
 *   GET    /api/threats/export   download all my history as JSON
 *   GET    /api/threats/:id      one record
 *   PATCH  /api/threats/:id      user feedback (e.g. "false_positive")
 *   DELETE /api/threats/:id      delete one record
 *   DELETE /api/threats          delete ALL my history
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const db = require('../db/store');
const { redact, maskSender } = require('../../../engine/privacy');
const { HttpError, oneOf, int, str } = require('../utils/validate');
const { requireAuth } = require('../middleware');

const router = express.Router();
router.use(requireAuth);

const LEVELS = ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const CATEGORIES = ['fraud', 'phishing', 'spam', 'malware', 'safe'];
const CHANNELS = ['sms', 'whatsapp', 'email', 'notification', 'url', 'manual'];
const FEEDBACK = ['confirmed', 'false_positive', 'reported', 'ignored', ''];

/**
 * cleanItem(raw, userId, deviceId, allowSnippet)
 * Validates one synced detection and keeps ONLY whitelisted metadata fields.
 * Even if the phone sent full text, it is redacted here (defence in depth).
 */
function cleanItem(raw, userId, deviceId, allowSnippet) {
  if (!raw || typeof raw !== 'object') throw new HttpError(400, 'Each item must be an object');
  const riskScore = Math.min(100, Math.max(0, Number(raw.riskScore) || 0));
  return {
    userId,
    deviceId,
    clientId: String(raw.clientId || '').slice(0, 100),
    channel: CHANNELS.includes(raw.channel) ? raw.channel : 'notification',
    sourceApp: String(raw.sourceApp || '').slice(0, 100),
    sender: maskSender(raw.sender),
    riskScore,
    level: LEVELS.includes(raw.level) ? raw.level : 'LOW',
    category: CATEGORIES.includes(raw.category) ? raw.category : 'spam',
    reasons: Array.isArray(raw.reasons) ? raw.reasons.slice(0, 10).map((r) => String(r).slice(0, 300)) : [],
    urls: Array.isArray(raw.urls)
      ? raw.urls.slice(0, 10).map((u) => ({ domain: String(u.domain || '').slice(0, 253), score: Number(u.score) || 0, label: String(u.label || '').slice(0, 20) }))
      : [],
    snippet: allowSnippet ? redact(raw.snippet) : '',
    contentHash: String(raw.contentHash || '').slice(0, 64),
    detectedAt: isNaN(Date.parse(raw.detectedAt)) ? new Date().toISOString() : new Date(raw.detectedAt).toISOString(),
    engineVersion: String(raw.engineVersion || '').slice(0, 20),
    feedback: FEEDBACK.includes(raw.feedback) ? raw.feedback : '',
  };
}

/**
 * POST /api/threats/sync
 * Body: {deviceId, items:[...]} – up to 200 items per call.
 * Items already uploaded (same clientId) are skipped, so the phone can safely
 * retry after a network error.
 */
router.post('/sync', async (req, res) => {
  const settings = req.user.settings || {};
  if (settings.syncEnabled === false) throw new HttpError(403, 'Sync is turned off in your privacy settings.');
  const deviceId = str(req.body.deviceId, { field: 'deviceId', required: true, max: 100 });
  const items = req.body.items;
  if (!Array.isArray(items) || !items.length) throw new HttpError(400, 'items must be a non-empty array');
  if (items.length > 200) throw new HttpError(400, 'At most 200 items per sync');

  const existing = new Set(db.threats.find((t) => t.userId === req.user.id && t.clientId).map((t) => t.clientId));
  const fresh = items.map((i) => cleanItem(i, req.user.id, deviceId, !!settings.shareSnippets)).filter((i) => !i.clientId || !existing.has(i.clientId));
  const saved = fresh.length ? await db.threats.insertMany(fresh) : [];
  const device = db.devices.findOne((d) => d.userId === req.user.id && d.deviceId === deviceId);
  if (device) await db.devices.update(device.id, { lastSyncAt: new Date().toISOString() });
  res.json({ received: items.length, saved: saved.length, skippedDuplicates: items.length - saved.length, syncedClientIds: items.map((i) => i.clientId).filter(Boolean) });
});

/**
 * filterThreats(user, query) – applies the list filters shared by list/export.
 */
function filterThreats(user, q) {
  const level = oneOf(q.level, LEVELS, 'level', null);
  const category = oneOf(q.category, CATEGORIES, 'category', null);
  const channel = oneOf(q.channel, CHANNELS, 'channel', null);
  const search = String(q.q || '').toLowerCase().slice(0, 100);
  const from = q.from ? Date.parse(q.from) : null;
  const to = q.to ? Date.parse(q.to) : null;
  return db.threats
    .find((t) => t.userId === user.id)
    .filter((t) => (!level || t.level === level) && (!category || t.category === category) && (!channel || t.channel === channel))
    .filter((t) => (!from || Date.parse(t.detectedAt) >= from) && (!to || Date.parse(t.detectedAt) <= to))
    .filter((t) => !search || [t.sourceApp, t.sender, t.snippet, ...t.reasons, ...t.urls.map((u) => u.domain)].join(' ').toLowerCase().includes(search))
    .sort((a, b) => Date.parse(b.detectedAt) - Date.parse(a.detectedAt));
}

/** GET /api/threats?level=&category=&channel=&q=&from=&to=&page=1&limit=20 */
router.get('/', (req, res) => {
  const all = filterThreats(req.user, req.query);
  const limit = int(req.query.limit, { min: 1, max: 100, fallback: 20 });
  const page = int(req.query.page, { min: 1, fallback: 1 });
  const items = all.slice((page - 1) * limit, page * limit).map(({ userId, ...t }) => t);
  res.json({ items, total: all.length, page, pages: Math.max(1, Math.ceil(all.length / limit)) });
});

/** GET /api/threats/export – full history as a downloadable JSON file. */
router.get('/export', (req, res) => {
  const items = filterThreats(req.user, {}).map(({ userId, ...t }) => t);
  res.setHeader('Content-Disposition', 'attachment; filename="guardian-history.json"');
  res.json({ exportedAt: new Date().toISOString(), user: { name: req.user.name, email: req.user.email }, items });
});

router.get('/:id', (req, res) => {
  const t = db.threats.findOne((x) => x.id === req.params.id && x.userId === req.user.id);
  if (!t) throw new HttpError(404, 'Record not found');
  const { userId, ...rest } = t;
  res.json({ item: rest });
});

/** PATCH /api/threats/:id – Body: {feedback} (used to measure false positives). */
router.patch('/:id', async (req, res) => {
  const t = db.threats.findOne((x) => x.id === req.params.id && x.userId === req.user.id);
  if (!t) throw new HttpError(404, 'Record not found');
  const feedback = oneOf(req.body.feedback, FEEDBACK, 'feedback', '');
  const { userId, ...rest } = await db.threats.update(t.id, { feedback });
  res.json({ item: rest });
});

router.delete('/:id', async (req, res) => {
  const n = await db.threats.remove((x) => x.id === req.params.id && x.userId === req.user.id);
  if (!n) throw new HttpError(404, 'Record not found');
  res.json({ ok: true });
});

router.delete('/', async (req, res) => {
  const n = await db.threats.remove((x) => x.userId === req.user.id);
  res.json({ ok: true, deleted: n });
});

module.exports = router;
