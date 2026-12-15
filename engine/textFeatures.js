/**
 * engine/textFeatures.js
 * ----------------------------------------------------------------------------
 * Natural Language Processing (NLP) helpers for message analysis.
 *
 * This file contains:
 *   1. Text normalisation and tokenisation used by every other module.
 *   2. A library of explainable "linguistic signals" – suspicious phrases and
 *      patterns that scam / phishing messages commonly use (urgency, requests
 *      for OTPs, prize claims, impersonation of banks, etc.).
 *
 * Every signal has a weight (how strongly it suggests fraud) and a
 * human-readable explanation so that the final risk score can always be
 * explained to the user (Explainable AI requirement of the project).
 *
 * The module is plain CommonJS with zero dependencies so it runs unchanged on
 * Node.js (backend) and inside React Native / Hermes (mobile app).
 * ----------------------------------------------------------------------------
 */

'use strict';

/**
 * normalizeText(text)
 * Lower-cases text, converts common "leet speak" / look-alike characters used
 * to dodge filters (e.g. "Acc0unt", "ver1fy", "$ale") back to letters,
 * collapses whitespace and removes zero-width characters.
 * @param {string} text - raw message text
 * @returns {string} normalised text
 */
function normalizeText(text) {
  if (!text) return '';
  return String(text)
    .replace(/[​-‍﻿]/g, '') // zero-width characters
    .normalize('NFKC') // full-width / stylised unicode -> plain
    .toLowerCase()
    // look-alike characters between letters: "acc0unt" -> "account"
    .replace(/([a-z])0(?=[a-z])/g, '$1o')
    .replace(/([a-z])1(?=[a-z])/g, '$1i')
    .replace(/([a-z])3(?=[a-z])/g, '$1e')
    .replace(/([a-z])@(?=[a-z])/g, '$1a')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * tokenize(text)
 * Splits normalised text into word tokens and adds bigrams (pairs of
 * consecutive words). Bigrams like "verify account" carry much more meaning
 * than the single words, which improves the Naive Bayes classifier.
 * URLs are replaced by a single "__url__" token, numbers by "__num__".
 * @param {string} text - raw or normalised text
 * @returns {string[]} list of unigram + bigram tokens
 */
function tokenize(text) {
  const clean = normalizeText(text)
    .replace(/https?:\/\/\S+|www\.\S+/g, ' __url__ ')
    .replace(/[£$€₹]\s?\d[\d,.]*/g, ' __money__ ')
    .replace(/\b\d{4,}\b/g, ' __longnum__ ')
    .replace(/\b\d+\b/g, ' __num__ ')
    .replace(/[^a-z_\s]/g, ' ');
  const words = clean.split(/\s+/).filter((w) => w.length > 1 && !STOPWORDS.has(w));
  const tokens = words.slice();
  for (let i = 0; i < words.length - 1; i++) tokens.push(words[i] + '_' + words[i + 1]);
  return tokens;
}

// Very common English words that carry no signal for classification.
const STOPWORDS = new Set(
  'the a an and or of to in on at for is are was were be been it this that with as by from you your yours we our us i me my he she they them his her its am do does did have has had will would can could should shall may might not no so if but than then there here what which who whom when where why how all any each few more most other some such only own same too very just also into about over under again further once'.split(
    ' ',
  ),
);

/**
 * SIGNALS
 * The explainable pattern library. Each entry:
 *   id        – stable identifier (used in analytics)
 *   category  – which threat type it points to
 *   weight    – contribution to the linguistic score (0..1, higher = riskier)
 *   pattern   – regular expression run against normalised text
 *   reason    – sentence shown to the user when the pattern matches
 */
const SIGNALS = [
  // --- Urgency & pressure -----------------------------------------------------
  { id: 'urgency', category: 'phishing', weight: 0.35,
    pattern: /\b(urgent(ly)?|immediately|right away|act now|within (24|48) ?(hours|hrs)|last (chance|warning)|final (notice|reminder|warning)|expires? (today|soon|in)|limited time)\b/,
    reason: 'Uses urgent or pressuring language to make you act quickly without thinking.' },
  { id: 'threat_of_loss', category: 'phishing', weight: 0.45,
    pattern: /\b(account|card|service|number|sim|upi|wallet)\b.{0,40}\b(suspend(ed)?|block(ed)?|deactivat(e|ed)|clos(e|ed)|terminat(e|ed)|disabled|restricted|frozen|locked)\b/,
    reason: 'Threatens that an account, card or service will be blocked or suspended.' },
  { id: 'legal_threat', category: 'fraud', weight: 0.45,
    pattern: /\b(arrest|warrant|police|legal action|court|lawsuit|penalty|fine of|customs (duty|fee)|cyber ?crime (cell|department)|digital arrest)\b/,
    reason: 'Mentions police, arrest, court or legal penalties – a common intimidation tactic.' },

  // --- Credential / OTP harvesting -------------------------------------------
  { id: 'otp_request', category: 'fraud', weight: 0.7,
    pattern: /\b(share|send|tell|give|provide|forward|reply with)\b.{0,30}\b(otp|one ?time ?password|verification code|pin|cvv|password|passcode|security code)\b/,
    reason: 'Asks you to share an OTP, PIN, CVV or password. Legitimate organisations never ask for these.' },
  { id: 'credential_verify', category: 'phishing', weight: 0.45,
    pattern: /\b(verify|confirm|update|validate|re-?activate|unlock|secure)\b.{0,30}\b(account|identity|details|information|kyc|pan|aadhaar|card|bank|credentials|login|profile)\b/,
    reason: 'Asks you to verify or update account / identity details, a classic phishing request.' },
  { id: 'kyc', category: 'fraud', weight: 0.5,
    pattern: /\b(kyc|know your customer|pan ?card|aadhaar|e-?kyc)\b.{0,40}\b(update|expire|pending|block|verify|complete|suspend)/,
    reason: 'Claims your KYC / identity document must be updated – frequently used in banking scams.' },
  { id: 'login_link', category: 'phishing', weight: 0.35,
    pattern: /\b(click|tap|open|visit|follow)\b.{0,25}\b(link|here|below|url|button)\b/,
    reason: 'Pushes you to click a link.' },

  // --- Money & prizes ----------------------------------------------------------
  { id: 'prize', category: 'spam', weight: 0.5,
    pattern: /\b(you('ve| have)? (won|been selected)|winner|congratulations|lucky draw|lottery|jackpot|claim (your|the) (prize|reward|gift)|free (gift|iphone|voucher|recharge))\b/,
    reason: 'Claims you have won a prize, lottery or free gift.' },
  { id: 'money_request', category: 'fraud', weight: 0.5,
    pattern: /\b(pay|transfer|send|deposit)\b.{0,30}(__money__|\b(rs\.?|inr|usd|money|amount|fee|charges?|processing fee|advance)\b)/,
    reason: 'Asks you to pay or transfer money (often a "small fee" to release a larger amount).' },
  { id: 'refund_bait', category: 'fraud', weight: 0.4,
    pattern: /\b(refund|cashback|reimbursement|tax return|compensation)\b.{0,40}\b(pending|approved|claim|click|receive|credited)\b/,
    reason: 'Offers an unexpected refund, cashback or compensation to lure you.' },
  { id: 'investment', category: 'fraud', weight: 0.5,
    pattern: /\b(guaranteed (returns?|profit)|double your (money|investment)|crypto|bitcoin|forex|trading (tips|group)|daily (profit|income)|\d+% (return|profit))\b/,
    reason: 'Promises guaranteed or unrealistic investment returns (crypto / trading scam pattern).' },
  { id: 'job_scam', category: 'fraud', weight: 0.45,
    pattern: /\b(work from home|part[- ]time job|earn (rs\.?|₹|\$)?\s?__?(num|longnum|money)__? ?(per|a|\/) ?(day|hour)|like (and|&) subscribe|youtube (likes|task)|task based (job|earning)|registration fee)\b/,
    reason: 'Looks like a fake job / task-earning offer.' },
  { id: 'loan', category: 'spam', weight: 0.3,
    pattern: /\b(pre-?approved|instant)\b.{0,20}\b(loan|credit|personal loan)\b/,
    reason: 'Unsolicited pre-approved loan or credit offer.' },

  // --- Impersonation ----------------------------------------------------------
  { id: 'bank_impersonation', category: 'phishing', weight: 0.25,
    pattern: /\b(dear (customer|user|valued customer|account holder|sir\/madam)|bank (team|alert|security)|customer (care|support) (team|executive))\b/,
    reason: 'Uses a generic greeting such as "Dear Customer" instead of your name.' },
  { id: 'delivery_scam', category: 'phishing', weight: 0.4,
    pattern: /\b(package|parcel|shipment|delivery|courier)\b.{0,40}\b(held|on hold|failed|pending|unable|address (incomplete|issue)|reschedule|customs)\b/,
    reason: 'Claims a parcel delivery failed or is on hold – a widespread "smishing" scam.' },
  { id: 'utility_disconnect', category: 'fraud', weight: 0.5,
    pattern: /\b(electricity|power|gas|water)\b.{0,40}\b(disconnect(ed|ion)?|cut|bill (not )?(paid|update))\b/,
    reason: 'Threatens electricity / utility disconnection – a common payment scam.' },
  { id: 'family_emergency', category: 'fraud', weight: 0.45,
    pattern: /\b(hi (mum|mom|dad)|new number|lost my phone|in trouble|hospital|accident)\b.{0,60}\b(send|transfer|money|help|urgent)\b/,
    reason: 'Pretends to be a family member in an emergency asking for money.' },
  { id: 'remote_access', category: 'fraud', weight: 0.6,
    pattern: /\b(anydesk|teamviewer|quick ?support|rustdesk|screen ?share|install (this|the) app|download (this|the) apk|\.apk\b)/,
    reason: 'Asks you to install remote-access software or an APK file, which can give attackers control of your phone.' },

  // --- Spam style -------------------------------------------------------------
  { id: 'unsubscribe_spam', category: 'spam', weight: 0.2,
    pattern: /\b(reply stop|txt stop|unsubscribe|opt[- ]?out|t&c'?s? apply|per (msg|week|min)|premium rate)\b/,
    reason: 'Contains marketing-spam markers (premium-rate / opt-out wording).' },
  { id: 'call_now', category: 'spam', weight: 0.25,
    pattern: /\b(call|ring|whatsapp|contact)\b.{0,15}\b(now|today|immediately|on|at)\b.{0,20}\b\d{6,}\b/,
    reason: 'Pressures you to call or message an unknown number.' },
];

/**
 * styleSignals(rawText)
 * Computes stylistic features that are not phrase-based: shouting in capital
 * letters, excessive exclamation marks, many currency symbols and so on.
 * @param {string} rawText - the original (un-normalised) message text
 * @returns {Array<{id,category,weight,reason}>} matched style signals
 */
function styleSignals(rawText) {
  const out = [];
  const text = String(rawText || '');
  const letters = text.replace(/[^A-Za-z]/g, '');
  const caps = text.replace(/[^A-Z]/g, '');
  if (letters.length >= 20 && caps.length / letters.length > 0.6) {
    out.push({ id: 'all_caps', category: 'spam', weight: 0.2, reason: 'Written mostly in CAPITAL letters, typical of spam.' });
  }
  if ((text.match(/!/g) || []).length >= 3) {
    out.push({ id: 'exclamations', category: 'spam', weight: 0.15, reason: 'Uses many exclamation marks to create excitement.' });
  }
  if ((text.match(/[£$€₹]/g) || []).length >= 2) {
    out.push({ id: 'money_symbols', category: 'spam', weight: 0.15, reason: 'Mentions money amounts repeatedly.' });
  }
  return out;
}

/**
 * extractSignals(text)
 * Runs the whole signal library against a message.
 * @param {string} text - raw message text
 * @returns {Array<{id,category,weight,reason,match}>} all signals that fired
 */
function extractSignals(text) {
  const norm = normalizeText(text)
    .replace(/[£$€₹]\s?\d[\d,.]*/g, '__money__');
  const hits = [];
  for (const s of SIGNALS) {
    const m = norm.match(s.pattern);
    if (m) hits.push({ id: s.id, category: s.category, weight: s.weight, reason: s.reason, match: m[0].slice(0, 60) });
  }
  return hits.concat(styleSignals(text));
}

/**
 * linguisticScore(signals)
 * Converts the list of fired signals into a single 0..1 score using
 * "noisy-OR" combination: score = 1 - Π(1 - weight).
 * Noisy-OR means each extra independent signal increases the risk, but the
 * score never exceeds 1 and a single weak signal stays low.
 * @param {Array<{weight:number}>} signals
 * @returns {number} score between 0 and 1
 */
function linguisticScore(signals) {
  let keep = 1;
  for (const s of signals) keep *= 1 - s.weight;
  return 1 - keep;
}

module.exports = { normalizeText, tokenize, extractSignals, linguisticScore, SIGNALS, STOPWORDS };
