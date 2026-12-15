/**
 * engine/emailAnalyzer.js
 * ----------------------------------------------------------------------------
 * Email threat detection (Module 5).
 *
 * Looks at the e-mail "envelope" (who it claims to be from, where replies go,
 * attachment names, subject) in addition to the body text. The body text and
 * links are scored by the normal message and URL analysers in engine/index.js;
 * this module only adds e-mail specific phishing indicators.
 * ----------------------------------------------------------------------------
 */

'use strict';

const { parseUrl, urlFeatures, BRANDS } = require('./urlAnalyzer');

/**
 * parseAddress(value)
 * Splits '"PayPal Support" <help@paypa1-secure.com>' into name and address.
 * @param {string} value
 * @returns {{name:string, address:string, domain:string}}
 */
function parseAddress(value) {
  const v = String(value || '').trim();
  const m = v.match(/^\s*"?([^"<]*)"?\s*<([^>]+)>\s*$/);
  const name = m ? m[1].trim() : '';
  const address = (m ? m[2] : v).trim().toLowerCase();
  const domain = address.includes('@') ? address.split('@').pop() : '';
  return { name, address, domain };
}

/**
 * analyzeEmailEnvelope({from, replyTo, subject, attachments})
 * @param {object} email
 * @param {string} [email.from]        - From header (name + address)
 * @param {string} [email.replyTo]     - Reply-To header
 * @param {string} [email.subject]     - Subject line
 * @param {string[]} [email.attachments] - attachment file names
 * @returns {{score:number, signals:Array<{id,weight,reason}>}} score 0..1
 */
function analyzeEmailEnvelope(email = {}) {
  const signals = [];
  const add = (id, weight, reason) => signals.push({ id, weight, reason, category: 'phishing' });
  const from = parseAddress(email.from);
  const replyTo = parseAddress(email.replyTo);

  if (from.domain) {
    const { features, official } = urlFeatures('https://' + from.domain + '/');
    const nameLower = from.name.toLowerCase().replace(/\s+/g, '');
    const brand = BRANDS.find((b) => nameLower.includes(b));
    if (brand && !official && !from.domain.includes(brand)) {
      add('display_name_spoof', 0.6, `The sender name says "${from.name}" but the e-mail actually comes from "${from.domain}".`);
    }
    const typo = features.find((f) => f.id === 'typosquat' || f.id === 'brand_impersonation');
    if (typo) add('sender_lookalike', 0.6, `Sender domain: ${typo.reason}`);
    if (features.some((f) => f.id === 'risky_tld')) add('sender_risky_tld', 0.3, `The sender's domain "${from.domain}" uses a domain ending often abused by scammers.`);
    if (/^(gmail|yahoo|outlook|hotmail|proton|aol)\./.test(from.domain) && brand) {
      add('freemail_brand', 0.5, `Claims to be "${brand}" but was sent from a free personal mailbox (${from.domain}).`);
    }
  }
  if (replyTo.domain && from.domain && parseUrl('x://' + replyTo.domain).domain !== parseUrl('x://' + from.domain).domain) {
    add('reply_to_mismatch', 0.4, `Replies would go to a different domain (${replyTo.domain}) than the sender (${from.domain}).`);
  }
  for (const a of email.attachments || []) {
    if (/\.(exe|scr|js|vbs|bat|cmd|iso|img|apk|jar|msi|html?|hta|lnk)$/i.test(a) || /\.(docm|xlsm|pptm)$/i.test(a)) {
      add('dangerous_attachment', 0.6, `Attachment "${a}" is a file type commonly used to deliver malware.`);
      break;
    }
    if (/\.(zip|rar|7z)$/i.test(a)) {
      add('archive_attachment', 0.25, `Attachment "${a}" is a compressed archive which may hide malware.`);
      break;
    }
  }
  if (/\b(re:|fwd?:)\s*(urgent|invoice|payment|action required)/i.test(email.subject || '')) {
    add('fake_reply_subject', 0.25, 'The subject pretends to be part of an existing conversation about payment / urgent action.');
  }
  let keep = 1;
  for (const s of signals) keep *= 1 - s.weight;
  return { score: 1 - keep, signals };
}

module.exports = { analyzeEmailEnvelope, parseAddress };
