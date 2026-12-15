/**
 * engine/index.js
 * ----------------------------------------------------------------------------
 * Public entry point of the threat detection engine.
 *
 * The SAME engine runs:
 *   - on the phone (React Native) for private, offline, real-time analysis of
 *     notifications – message text never has to leave the device;
 *   - on the backend (Express) for the dashboard "Analyze" tool, for e-mail
 *     checks and for evaluation scripts.
 *
 * Main function: analyze(input, options) -> explainable result object.
 * ----------------------------------------------------------------------------
 */

'use strict';

const { extractSignals, linguisticScore } = require('./textFeatures');
const nb = require('./naiveBayes');
const { extractUrls, scoreUrl } = require('./urlAnalyzer');
const { analyzeEmailEnvelope } = require('./emailAnalyzer');
const { fuse, riskLevel, recommendations, DEFAULT_CONFIG } = require('./riskFusion');

const ENGINE_VERSION = '1.0.0';

let model = null;
let config = DEFAULT_CONFIG;
try {
  model = require('./model/nb-model.json');
} catch (e) {
  model = null; // engine still works with rules + URL model only
}
try {
  config = { ...DEFAULT_CONFIG, ...require('./model/config.json') };
} catch (e) {
  config = DEFAULT_CONFIG;
}

/**
 * setModel(m) / setConfig(c)
 * Replace the classifier or fusion configuration at runtime (used by the
 * training / optimisation scripts and by tests).
 */
function setModel(m) {
  model = m;
}
function setConfig(c) {
  config = { ...DEFAULT_CONFIG, ...c };
}
function getConfig() {
  return config;
}

// Words that show a message claims to come from an organisation.
const ORG_CLAIM = /\b(bank|kyc|account|card|upi|courier|parcel|delivery|electricity|income tax|customs|police|amazon|flipkart|paytm|sbi|hdfc|icici|paypal|netflix|apple|microsoft)\b/i;

/**
 * contextScore(input, signals)
 * Context-aware signals that depend on WHO sent the message and through which
 * channel, not only on the words.
 * @returns {{score:number, reasons:Array<{id,weight,reason,category}>}}
 */
function contextScore(input, signals) {
  const out = [];
  const sender = String(input.sender || '').replace(/[\s-]/g, '');
  const looksLikePhone = /^\+?\d{10,14}$/.test(sender);
  const text = String(input.text || '');
  if ((input.channel === 'sms' || input.channel === 'whatsapp') && looksLikePhone && ORG_CLAIM.test(text)) {
    out.push({ id: 'org_from_personal_number', weight: 0.6, category: 'fraud',
      reason: 'The message claims to be from a company or bank but was sent from a personal phone number.' });
  }
  if (input.channel === 'whatsapp' && looksLikePhone && signals.some((s) => ['money_request', 'otp_request', 'family_emergency'].includes(s.id))) {
    out.push({ id: 'unknown_contact_money', weight: 0.4, category: 'fraud',
      reason: 'An unsaved WhatsApp number is asking for money or codes.' });
  }
  let keep = 1;
  for (const s of out) keep *= 1 - s.weight;
  return { score: 1 - keep, reasons: out };
}

/**
 * analyze(input, options)
 * Runs every detector and fuses the results.
 *
 * @param {object} input
 * @param {'sms'|'whatsapp'|'email'|'notification'|'url'|'manual'} [input.channel]
 * @param {string} [input.text]        message / e-mail body / notification text
 * @param {string} [input.url]         a single URL to check (channel 'url')
 * @param {string} [input.sender]      sender phone number / name
 * @param {string} [input.from]        e-mail From header
 * @param {string} [input.replyTo]     e-mail Reply-To header
 * @param {string} [input.subject]     e-mail subject
 * @param {string[]} [input.attachments] e-mail attachment names
 * @param {object} [options]
 * @param {Object<string,{listed:boolean,source:string}>} [options.intel] threat-intel results keyed by URL
 * @returns {object} result – see README "Analysis result format"
 */
function analyze(input = {}, options = {}) {
  const t0 = Date.now();
  const channel = input.channel || 'manual';
  const text = [input.subject, input.text].filter(Boolean).join('\n');

  // 1) NLP linguistic signals
  const signals = text ? extractSignals(text) : [];
  const ling = linguisticScore(signals);

  // 2) Trained classifier
  let classifier = { label: 'unknown', probabilities: {}, topTokens: [] };
  let clsRisk = 0;
  if (model && text && text.length > 3) {
    classifier = nb.predict(model, text);
    const p = classifier.probabilities;
    clsRisk = (p.fraud || 0) + 0.5 * (p.spam || 0);
    // Genuine OTP / alert messages usually carry a safety disclaimer and no link.
    if (/\b(do not|don't|never) share\b/i.test(text) && !/https?:|www\./i.test(text) && !signals.some((s) => s.id === 'otp_request')) clsRisk *= 0.5;
  }

  // 3) URL analysis (+ threat intelligence)
  const urls = (input.url ? [input.url] : []).concat(extractUrls(text)).slice(0, 10);
  const uniqueUrls = [...new Set(urls)];
  const intel = options.intel || {};
  const urlResults = uniqueUrls.map((u) => scoreUrl(u, intel[u]));
  const urlRisk = urlResults.reduce((m, r) => Math.max(m, r.score), 0);
  const intelListed = urlResults.some((r) => intel[r.url] && intel[r.url].listed);

  // 4) E-mail envelope
  const email = channel === 'email' ? analyzeEmailEnvelope(input) : { score: 0, signals: [] };

  // 5) Sender / channel context
  const ctx = contextScore({ ...input, channel, text }, signals);

  // 6) Adaptive fusion
  const fused = fuse({ linguistic: ling, classifier: clsRisk, url: urlRisk, email: email.score, context: ctx.score, intelListed }, config);
  const level = riskLevel(fused.risk, config.thresholds);

  // 7) Category: which kind of threat contributed most
  const catScore = { fraud: 0, phishing: 0, spam: 0, malware: 0 };
  for (const s of signals.concat(email.signals, ctx.reasons)) catScore[s.category] = (catScore[s.category] || 0) + s.weight;
  if (classifier.label === 'fraud') catScore.fraud += classifier.probabilities.fraud;
  if (classifier.label === 'spam') catScore.spam += classifier.probabilities.spam;
  catScore.phishing += urlRisk * 1.5;
  if (urlResults.some((r) => r.features.includes('executable')) || signals.some((s) => s.id === 'remote_access')) catScore.malware += 2;
  let category = Object.keys(catScore).reduce((a, b) => (catScore[a] >= catScore[b] ? a : b));
  if (level === 'SAFE') category = 'safe';

  // 8) Explanations (most important first)
  const reasons = [];
  if (intelListed) reasons.push('A link in this content is on a known malicious / phishing list.');
  [...signals, ...email.signals, ...ctx.reasons].sort((a, b) => b.weight - a.weight).forEach((s) => reasons.push(s.reason));
  urlResults.filter((r) => r.score >= 0.45).forEach((r) => r.reasons.slice(0, 3).forEach((x) => reasons.push(`Link ${r.domain}: ${x}`)));
  if (classifier.topTokens.length && classifier.label !== 'legitimate' && classifier.probabilities[classifier.label] > 0.6) {
    reasons.push(`The trained model classified the wording as "${classifier.label}" (${Math.round(classifier.probabilities[classifier.label] * 100)}% confidence), influenced by: ${classifier.topTokens.slice(0, 4).map((t) => `"${t.token}"`).join(', ')}.`);
  }
  if (!reasons.length && level !== 'SAFE') {
    reasons.push(`The wording is statistically similar to ${category} messages, but no strong warning signs were found (low confidence).`);
  }
  const uniqueReasons = [...new Set(reasons)];

  const signalIds = signals.map((s) => s.id).concat(email.signals.map((s) => s.id), ctx.reasons.map((s) => s.id));

  return {
    engineVersion: ENGINE_VERSION,
    channel,
    riskScore: Math.round(fused.risk * 100), // 0..100 for display
    risk: Math.round(fused.risk * 1000) / 1000, // 0..1
    level,
    category,
    isThreat: fused.risk >= (config.alertThreshold ?? 0.4),
    label: classifier.label,
    reasons: uniqueReasons.length ? uniqueReasons.slice(0, 8) : ['No suspicious patterns were found.'],
    recommendations: recommendations(level, category, signalIds, urlResults.length > 0),
    signals: signalIds,
    components: {
      linguistic: round(ling),
      classifier: round(clsRisk),
      url: round(urlRisk),
      email: round(email.score),
      context: round(ctx.score),
      contributions: fused.contributions,
      agreement: fused.agreement,
    },
    classifier: { label: classifier.label, probabilities: mapRound(classifier.probabilities) },
    urls: urlResults,
    latencyMs: Date.now() - t0,
  };
}

function round(x) {
  return Math.round(x * 1000) / 1000;
}
function mapRound(o) {
  const r = {};
  for (const k of Object.keys(o || {})) r[k] = round(o[k]);
  return r;
}

const privacy = require('./privacy');

module.exports = { analyze, setModel, setConfig, getConfig, ENGINE_VERSION, extractUrls, scoreUrl, privacy };
