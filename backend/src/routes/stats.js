/**
 * backend/src/routes/stats.js
 * ----------------------------------------------------------------------------
 * Module 8 – dashboard analytics.
 *   GET /api/stats/summary?days=30
 *   -> totals, today/this month counts, daily series, monthly series,
 *      categories, risk-level distribution, channels, source apps, top
 *      suspicious domains and false-positive feedback rate.
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const db = require('../db/store');
const { int } = require('../utils/validate');
const { requireAuth } = require('../middleware');

const router = express.Router();
router.use(requireAuth);

/** countBy(list, keyFn) – {key: count} sorted by count desc. */
function countBy(list, keyFn) {
  const m = {};
  for (const x of list) {
    const k = keyFn(x);
    if (k) m[k] = (m[k] || 0) + 1;
  }
  return Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1]));
}

/** dayKey(date) – "YYYY-MM-DD" in UTC. */
const dayKey = (d) => new Date(d).toISOString().slice(0, 10);
/** monthKey(date) – "YYYY-MM" in UTC. */
const monthKey = (d) => new Date(d).toISOString().slice(0, 7);

router.get('/summary', (req, res) => {
  const days = int(req.query.days, { min: 7, max: 365, fallback: 30 });
  const all = db.threats.find((t) => t.userId === req.user.id);
  const now = new Date();

  // Daily series for the last `days` days (zeros included so the chart has no gaps)
  const daily = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
    daily.push({ date: dayKey(d), count: 0, high: 0 });
  }
  const dailyIndex = Object.fromEntries(daily.map((d, i) => [d.date, i]));

  // Monthly series for the last 12 months
  const monthly = [];
  for (let i = 11; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    monthly.push({ month: monthKey(d), count: 0 });
  }
  const monthlyIndex = Object.fromEntries(monthly.map((m, i) => [m.month, i]));

  for (const t of all) {
    const di = dailyIndex[dayKey(t.detectedAt)];
    if (di !== undefined) {
      daily[di].count++;
      if (t.level === 'HIGH' || t.level === 'CRITICAL') daily[di].high++;
    }
    const mi = monthlyIndex[monthKey(t.detectedAt)];
    if (mi !== undefined) monthly[mi].count++;
  }

  const levels = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, ...countBy(all, (t) => t.level) };
  const domains = countBy(all.flatMap((t) => t.urls.filter((u) => u.score >= 0.45)), (u) => u.domain);
  const withFeedback = all.filter((t) => t.feedback === 'confirmed' || t.feedback === 'false_positive');

  res.json({
    total: all.length,
    today: all.filter((t) => dayKey(t.detectedAt) === dayKey(now)).length,
    thisMonth: all.filter((t) => monthKey(t.detectedAt) === monthKey(now)).length,
    highRisk: all.filter((t) => t.level === 'HIGH' || t.level === 'CRITICAL').length,
    averageRisk: all.length ? Math.round(all.reduce((s, t) => s + t.riskScore, 0) / all.length) : 0,
    daily,
    monthly,
    categories: countBy(all, (t) => t.category),
    levels,
    channels: countBy(all, (t) => t.channel),
    sourceApps: countBy(all, (t) => t.sourceApp),
    topDomains: Object.entries(domains).slice(0, 10).map(([domain, count]) => ({ domain, count })),
    feedback: {
      reviewed: withFeedback.length,
      falsePositives: withFeedback.filter((t) => t.feedback === 'false_positive').length,
      falsePositiveRate: withFeedback.length ? Math.round((withFeedback.filter((t) => t.feedback === 'false_positive').length / withFeedback.length) * 1000) / 1000 : null,
    },
    devices: db.devices.find((d) => d.userId === req.user.id).length,
  });
});

module.exports = router;
