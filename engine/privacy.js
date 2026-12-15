/**
 * engine/privacy.js
 * ----------------------------------------------------------------------------
 * Privacy helpers (Module 9). Used on the phone BEFORE anything is synced to
 * the server, and again on the server as a second line of defence.
 * ----------------------------------------------------------------------------
 */

'use strict';

/**
 * redact(text, maxLength)
 * Removes personal / secret data from a message snippet so it can be stored
 * safely: OTP-like codes, card / account / phone numbers, e-mail addresses and
 * money amounts are masked. The text is also shortened.
 * @param {string} text
 * @param {number} [maxLength=160]
 * @returns {string} redacted snippet
 */
function redact(text, maxLength = 160) {
  if (!text) return '';
  let s = String(text)
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[email]')
    .replace(/\b(?:\d[ -]?){12,19}\b/g, '[card/account]')
    .replace(/\+?\d[\d\s-]{8,}\d/g, '[number]')
    .replace(/\b\d{4,8}\b/g, '[code]')
    .replace(/(rs\.?|inr|₹|\$|£|€)\s?[\d,]+(\.\d+)?/gi, '[amount]');
  if (s.length > maxLength) s = s.slice(0, maxLength - 1) + '…';
  return s;
}

/**
 * maskSender(sender)
 * Keeps only enough of a phone number / name to recognise it:
 * "+919876543210" -> "+91******3210".
 */
function maskSender(sender) {
  const s = String(sender || '');
  if (/^\+?\d{7,}$/.test(s.replace(/[\s-]/g, ''))) {
    const d = s.replace(/[\s-]/g, '');
    return d.slice(0, 3) + '*'.repeat(Math.max(0, d.length - 7)) + d.slice(-4);
  }
  return s.slice(0, 40);
}

/**
 * contentHash(text)
 * Non-reversible 53-bit hash (cyrb53) of the message so duplicates can be
 * detected without storing the message itself.
 * @returns {string} hex hash
 */
function contentHash(text) {
  const str = String(text || '');
  let h1 = 0xdeadbeef ^ 0, h2 = 0x41c6ce57 ^ 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

module.exports = { redact, maskSender, contentHash };
