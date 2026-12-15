/**
 * backend/src/routes/analyze.js
 * ----------------------------------------------------------------------------
 * Modules 3, 4, 5, 6 exposed over HTTP.
 *   POST /api/analyze        analyse a message / e-mail / URL
 *        Body: {channel, text?, url?, sender?, from?, replyTo?, subject?,
 *               attachments?, save?}
 *        - Works without login (rate-limited) so anyone can test it.
 *        - When logged in and save=true, the result is stored in history.
 *   GET  /api/analyze/sources  which threat-intel sources are active
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const engine = require('../../../engine');
const intel = require('../services/threatIntel');
const db = require('../db/store');
const { str, oneOf, HttpError } = require('../utils/validate');
const { optionalAuth, rateLimit } = require('../middleware');

const router = express.Router();
const CHANNELS = ['sms', 'whatsapp', 'email', 'notification', 'url', 'manual'];

/**
 * POST /api/analyze
 * Validates input, runs threat-intel lookups for the links, then the engine.
 */
router.post('/', rateLimit({ windowMs: 60000, max: 60 }), optionalAuth, async (req, res) => {
  const b = req.body || {};
  const input = {
    channel: oneOf(b.channel, CHANNELS, 'channel', 'manual'),
    text: str(b.text, { field: 'text', max: 20000 }),
    url: str(b.url, { field: 'url', max: 2048 }),
    sender: str(b.sender, { field: 'sender', max: 200 }),
    from: str(b.from, { field: 'from', max: 300 }),
    replyTo: str(b.replyTo, { field: 'replyTo', max: 300 }),
    subject: str(b.subject, { field: 'subject', max: 1000 }),
    attachments: Array.isArray(b.attachments) ? b.attachments.slice(0, 20).map((a) => String(a).slice(0, 200)) : [],
  };
  if (!input.text && !input.url && !input.subject) throw new HttpError(400, 'Provide text, url or subject to analyse.');

  const urls = [...new Set((input.url ? [input.url] : []).concat(engine.extractUrls([input.subject, input.text].join('\n'))))].slice(0, 10);
  const intelResults = await intel.lookup(urls);
  const result = engine.analyze(input, { intel: intelResults });

  let saved = null;
  if (req.user && b.save === true && result.level !== 'SAFE') {
    const { redact, maskSender, contentHash } = engine.privacy;
    const share = req.user.settings && req.user.settings.shareSnippets;
    saved = await db.threats.insert({
      userId: req.user.id,
      deviceId: 'web-dashboard',
      channel: input.channel,
      sourceApp: 'Manual check',
      sender: maskSender(input.sender || input.from),
      riskScore: result.riskScore,
      level: result.level,
      category: result.category,
      reasons: result.reasons,
      urls: result.urls.map((u) => ({ domain: u.domain, score: u.score, label: u.label })),
      snippet: share ? redact(input.subject || input.text || input.url) : '',
      contentHash: contentHash(input.text + input.url + input.subject),
      detectedAt: new Date().toISOString(),
      engineVersion: result.engineVersion,
    });
  }
  res.json({ result, savedId: saved ? saved.id : null });
});

router.get('/sources', (req, res) => {
  res.json({ sources: intel.sources() });
});

module.exports = router;
