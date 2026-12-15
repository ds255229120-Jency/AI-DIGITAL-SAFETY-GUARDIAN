#!/usr/bin/env node
/**
 * backend/scripts/seed-demo.js
 * ----------------------------------------------------------------------------
 * Fills a server with realistic DEMO data through the public API, so the
 * dashboard charts can be seen before a phone has synced anything.
 *
 * Usage:
 *   node scripts/seed-demo.js                      # http://localhost:4000
 *   node scripts/seed-demo.js https://your-app.onrender.com
 *
 * Creates (or logs into) demo@guardian.local / demo12345 and uploads ~120
 * detections spread over the last 6 months, produced by the real engine.
 * ----------------------------------------------------------------------------
 */
'use strict';

const path = require('path');
const engine = require('../../engine');
const { loadTsv, seededRandom } = require('../../ml/common');

const BASE = (process.argv[2] || 'http://localhost:4000').replace(/\/$/, '');
const EMAIL = 'demo@guardian.local';
const PASSWORD = 'demo12345';

/** call(path, method, body, token) – JSON request helper. */
async function call(p, method, body, token) {
  const res = await fetch(BASE + p, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function main() {
  let r = await call('/api/auth/login', 'POST', { email: EMAIL, password: PASSWORD });
  if (r.status !== 200) r = await call('/api/auth/register', 'POST', { name: 'Demo User', email: EMAIL, password: PASSWORD });
  if (!r.data.token) throw new Error('Could not log in: ' + JSON.stringify(r.data));
  const token = r.data.token;
  await call('/api/auth/me', 'PATCH', { settings: { shareSnippets: true } }, token);
  await call('/api/devices', 'POST', { deviceId: 'demo-pixel', name: 'Demo Pixel 8', platform: 'android', osVersion: '15', appVersion: '1.0.0', monitoring: true }, token);

  const rand = seededRandom(7);
  const msgs = loadTsv(path.join(__dirname, '..', '..', 'ml', 'data', 'messages.tsv')).filter((m) => m.label !== 'legitimate');
  const apps = [
    ['sms', 'Messages'], ['sms', 'Messages'], ['whatsapp', 'WhatsApp'], ['email', 'Gmail'], ['notification', 'Telegram'],
  ];
  const items = [];
  for (let i = 0; i < 120; i++) {
    const m = msgs[Math.floor(rand() * msgs.length)];
    const [channel, sourceApp] = apps[Math.floor(rand() * apps.length)];
    const sender = '+9198' + String(Math.floor(rand() * 1e8)).padStart(8, '0');
    const res = engine.analyze({ channel, text: m.text, sender });
    if (res.level === 'SAFE') continue;
    const daysAgo = Math.floor(Math.pow(rand(), 2) * 180); // more recent days are busier
    items.push({
      clientId: `demo-${i}`,
      channel,
      sourceApp,
      sender,
      riskScore: res.riskScore,
      level: res.level,
      category: res.category,
      reasons: res.reasons,
      urls: res.urls.map((u) => ({ domain: u.domain, score: u.score, label: u.label })),
      snippet: engine.privacy.redact(m.text),
      contentHash: engine.privacy.contentHash(m.text),
      detectedAt: new Date(Date.now() - daysAgo * 86400000 - rand() * 86400000).toISOString(),
      engineVersion: res.engineVersion,
    });
  }
  r = await call('/api/threats/sync', 'POST', { deviceId: 'demo-pixel', items }, token);
  console.log('Sync result:', r.status, r.data);
  console.log(`\nOpen ${BASE}/ and sign in with ${EMAIL} / ${PASSWORD}`);
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
