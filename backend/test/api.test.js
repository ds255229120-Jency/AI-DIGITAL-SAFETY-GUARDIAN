/**
 * backend/test/api.test.js
 * ----------------------------------------------------------------------------
 * End-to-end API tests using Node's built-in test runner (no Jest/Mocha).
 * Run with:  npm test
 * A temporary data folder is used so your real database is never touched.
 * ----------------------------------------------------------------------------
 */
'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const os = require('os');
const fs = require('fs');
const path = require('path');

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-test-'));
const { createApp } = require('../src/app');

let server;
let base;
let token;

/** call(method, url, body) – helper that returns {status, body}. */
async function call(method, url, body, auth = true) {
  const res = await fetch(base + url, {
    method,
    headers: { 'Content-Type': 'application/json', ...(auth && token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, body: json };
}

before(async () => {
  server = createApp().listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test('health check', async () => {
  const r = await call('GET', '/api/health');
  assert.equal(r.status, 200);
  assert.equal(r.body.status, 'ok');
});

test('register, login, profile', async () => {
  let r = await call('POST', '/api/auth/register', { name: 'Test User', email: 'test@example.com', password: 'password123' });
  assert.equal(r.status, 201);
  assert.ok(r.body.token);
  assert.equal(r.body.user.passwordHash, undefined);
  r = await call('POST', '/api/auth/register', { name: 'Test User', email: 'test@example.com', password: 'password123' });
  assert.equal(r.status, 409);
  r = await call('POST', '/api/auth/login', { email: 'test@example.com', password: 'wrong-pass' });
  assert.equal(r.status, 401);
  r = await call('POST', '/api/auth/login', { email: 'TEST@example.com', password: 'password123' });
  assert.equal(r.status, 200);
  token = r.body.token;
  r = await call('GET', '/api/auth/me');
  assert.equal(r.body.user.email, 'test@example.com');
});

test('protected routes reject missing token', async () => {
  const r = await call('GET', '/api/threats', null, false);
  assert.equal(r.status, 401);
});

test('analyze detects a phishing SMS and saves it', async () => {
  const r = await call('POST', '/api/analyze', {
    channel: 'sms',
    sender: '+919876543210',
    text: 'Dear customer, your SBI account will be blocked today. Update your KYC immediately: http://sbi-kyc-update.xyz/login',
    save: true,
  });
  assert.equal(r.status, 200);
  assert.ok(['HIGH', 'CRITICAL'].includes(r.body.result.level), r.body.result.level);
  assert.ok(r.body.result.reasons.length > 0);
  assert.ok(r.body.savedId);
  assert.ok(r.body.result.reasons.some((x) => /blocklist/.test(x)), 'local blocklist should be used');
});

test('analyze treats a normal message as safe', async () => {
  const r = await call('POST', '/api/analyze', { channel: 'sms', text: 'Are we still meeting for lunch tomorrow at 1?' });
  assert.equal(r.body.result.level, 'SAFE');
});

test('analyze validates input', async () => {
  const r = await call('POST', '/api/analyze', { channel: 'sms' });
  assert.equal(r.status, 400);
});

test('device registration and threat sync (dedup)', async () => {
  let r = await call('POST', '/api/devices', { deviceId: 'dev-1', name: 'Pixel', platform: 'android', osVersion: '15' });
  assert.equal(r.status, 201);
  const item = { clientId: 'c-1', channel: 'whatsapp', sourceApp: 'WhatsApp', riskScore: 88, level: 'CRITICAL', category: 'fraud', reasons: ['x'], urls: [{ domain: 'bad.xyz', score: 0.9, label: 'malicious' }], detectedAt: new Date().toISOString() };
  r = await call('POST', '/api/threats/sync', { deviceId: 'dev-1', items: [item] });
  assert.equal(r.body.saved, 1);
  r = await call('POST', '/api/threats/sync', { deviceId: 'dev-1', items: [item] });
  assert.equal(r.body.saved, 0);
  r = await call('GET', '/api/threats?channel=whatsapp');
  assert.equal(r.body.total, 1);
});

test('stats summary', async () => {
  const r = await call('GET', '/api/stats/summary');
  assert.equal(r.status, 200);
  assert.equal(r.body.total, 2);
  assert.equal(r.body.daily.length, 30);
  assert.equal(r.body.monthly.length, 12);
});

test('model metrics are public', async () => {
  const r = await call('GET', '/api/model/metrics', null, false);
  assert.equal(r.status, 200);
  assert.ok(r.body.config.thresholds);
});

test('feedback, delete all, delete account', async () => {
  let r = await call('GET', '/api/threats');
  r = await call('PATCH', `/api/threats/${r.body.items[0].id}`, { feedback: 'false_positive' });
  assert.equal(r.body.item.feedback, 'false_positive');
  r = await call('DELETE', '/api/threats');
  assert.equal(r.body.deleted, 2);
  r = await call('DELETE', '/api/auth/me');
  assert.equal(r.status, 200);
  r = await call('GET', '/api/auth/me');
  assert.equal(r.status, 401);
});

test('unknown api route returns JSON 404, other paths serve dashboard', async () => {
  let r = await call('GET', '/api/nope');
  assert.equal(r.status, 404);
  r = await call('GET', '/history');
  assert.equal(r.status, 200);
});
