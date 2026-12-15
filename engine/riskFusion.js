/**
 * engine/riskFusion.js
 * ----------------------------------------------------------------------------
 * Adaptive Risk Fusion (Module 6) – the project's research contribution:
 * "Multi-Channel Adaptive Threat Detection with Explainable Risk Assessment".
 *
 * Individual detectors each give a probability (0..1):
 *   - linguistic  : NLP pattern library (textFeatures.js)
 *   - classifier  : trained Naive Bayes model (naiveBayes.js)
 *   - url         : phishing URL model (urlAnalyzer.js), worst link wins
 *   - email       : e-mail envelope indicators (emailAnalyzer.js)
 *   - context     : sender / channel context (e.g. bank message from a
 *                   personal phone number)
 *
 * They are combined with a *reliability-weighted noisy-OR*:
 *     risk = 1 - Π (1 - w_i · p_i)
 * where w_i expresses how much we trust detector i. When two or more
 * independent detectors agree (p > 0.5) an agreement bonus is added – this is
 * the "adaptive" part: agreement across channels raises confidence, a single
 * weak detector cannot raise a high alert on its own.
 *
 * Weights and alert thresholds are stored in engine/model/config.json and are
 * tuned on a validation set by `ml/optimize-thresholds.js`
 * (validation-based optimisation required by Module 6).
 * ----------------------------------------------------------------------------
 */

'use strict';

const DEFAULT_CONFIG = {
  weights: { linguistic: 0.85, classifier: 0.6, url: 0.95, email: 0.8, context: 0.5 },
  agreementBonus: 0.08,
  thresholds: { low: 0.2, medium: 0.4, high: 0.65, critical: 0.85 },
  alertThreshold: 0.4,
};

/**
 * fuse(components, config)
 * @param {{linguistic?:number, classifier?:number, url?:number, email?:number, context?:number, intelListed?:boolean}} components
 * @param {object} [config] - overrides DEFAULT_CONFIG (from model/config.json)
 * @returns {{risk:number, contributions:Object<string,number>, agreement:number}}
 *          contributions = how much each detector added (for explanations / charts)
 */
function fuse(components, config = DEFAULT_CONFIG) {
  const w = { ...DEFAULT_CONFIG.weights, ...(config.weights || {}) };
  let keep = 1;
  const contributions = {};
  let agreement = 0;
  for (const key of Object.keys(w)) {
    const p = Math.max(0, Math.min(1, components[key] || 0));
    const eff = w[key] * p;
    contributions[key] = Math.round(eff * 1000) / 1000;
    keep *= 1 - eff;
    if (p > 0.5) agreement++;
  }
  let risk = 1 - keep;
  if (agreement >= 2) risk = Math.min(1, risk + (config.agreementBonus ?? DEFAULT_CONFIG.agreementBonus) * (agreement - 1));
  if (components.intelListed) risk = Math.max(risk, 0.97);
  return { risk, contributions, agreement };
}

/**
 * riskLevel(risk, thresholds)
 * Maps a 0..1 risk to a named level.
 * @returns {'SAFE'|'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'}
 */
function riskLevel(risk, thresholds = DEFAULT_CONFIG.thresholds) {
  if (risk >= thresholds.critical) return 'CRITICAL';
  if (risk >= thresholds.high) return 'HIGH';
  if (risk >= thresholds.medium) return 'MEDIUM';
  if (risk >= thresholds.low) return 'LOW';
  return 'SAFE';
}

const ADVICE = {
  otp_request: 'Never share an OTP, PIN, CVV or password with anyone – not even someone claiming to be from your bank.',
  remote_access: 'Do not install apps or APK files sent in messages; they can give a stranger control of your phone.',
  money_request: 'Do not send money or pay "processing fees" to unlock prizes, refunds or loans.',
  credential_verify: 'Do not enter login or card details from a message link. Open the official app or type the website address yourself.',
  kyc: 'Banks do not suspend accounts over SMS/WhatsApp KYC links. Visit your branch or official app to check.',
  legal_threat: 'Police and courts do not demand payment over phone or chat. Hang up and call the official number yourself.',
  family_emergency: 'Call the family member on their known, old number before sending any money.',
  investment: 'Guaranteed high returns are a hallmark of investment scams. Check the company with your financial regulator.',
  job_scam: 'Real employers never ask you to pay a registration fee or do paid "like" tasks.',
  delivery_scam: 'Track parcels only from the courier’s official website or app, never from a message link.',
};

/**
 * recommendations(level, category, signalIds, hasUrl)
 * Builds a short list of safety actions tailored to what was detected.
 * @returns {string[]}
 */
function recommendations(level, category, signalIds, hasUrl) {
  if (level === 'SAFE') return ['No action needed. Stay alert for unexpected requests for money or personal details.'];
  const recs = [];
  for (const id of signalIds) if (ADVICE[id] && !recs.includes(ADVICE[id])) recs.push(ADVICE[id]);
  if (hasUrl && (level === 'HIGH' || level === 'CRITICAL' || level === 'MEDIUM')) recs.push('Do not open the link. If you already did, do not enter any information and close the page.');
  if (category === 'spam') recs.push('You can block the sender and report the message as spam.');
  if (level === 'HIGH' || level === 'CRITICAL') {
    recs.push('Block the sender and report the message (in India: cybercrime.gov.in or helpline 1930; elsewhere: your national cybercrime / fraud reporting service).');
    recs.push('If you shared details or money, contact your bank immediately using the number on your card.');
  }
  if (!recs.length) recs.push('Be cautious. Verify the sender through an official channel before responding.');
  return recs.slice(0, 5);
}

module.exports = { fuse, riskLevel, recommendations, DEFAULT_CONFIG };
