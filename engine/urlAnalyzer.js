/**
 * engine/urlAnalyzer.js
 * ----------------------------------------------------------------------------
 * Phishing URL detection (Module 4).
 *
 * Steps:
 *   1. extractUrls()   – find links inside any text (with or without http://)
 *   2. parseUrl()      – split a link into protocol / host / domain / path
 *   3. urlFeatures()   – compute lexical features known from phishing research
 *                        (IP address hosts, look-alike brand names, risky TLDs,
 *                        URL shorteners, "@" tricks, punycode, etc.)
 *   4. scoreUrl()      – combine the features with a logistic (sigmoid) model.
 *                        The weights are hand-calibrated (see README "Honest
 *                        notes") and can be re-fitted with `ml/train-url.js`.
 *
 * Our own URL parser is used instead of `new URL()` because React Native's URL
 * implementation is incomplete on some versions.
 * ----------------------------------------------------------------------------
 */

'use strict';

// Brands most often impersonated in phishing (extend freely).
const BRANDS = [
  'paypal', 'apple', 'icloud', 'microsoft', 'office365', 'outlook', 'google', 'gmail', 'amazon', 'netflix',
  'facebook', 'instagram', 'whatsapp', 'telegram', 'linkedin', 'dhl', 'fedex', 'ups', 'usps', 'royalmail',
  'indiapost', 'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'paytm', 'phonepe', 'gpay', 'bhim', 'irctc', 'flipkart',
  'chase', 'wellsfargo', 'bankofamerica', 'citi', 'hsbc', 'barclays', 'santander', 'coinbase', 'binance',
  'metamask', 'steam', 'adobe', 'dropbox', 'docusign', 'incometax', 'epfo', 'uidai', 'hmrc', 'irs',
];

// Official domains of the above brands – a brand name on one of these is fine.
const OFFICIAL_DOMAINS = new Set([
  'paypal.com', 'apple.com', 'icloud.com', 'microsoft.com', 'office.com', 'office365.com', 'outlook.com', 'live.com',
  'google.com', 'gmail.com', 'youtube.com', 'amazon.com', 'amazon.in', 'amazon.co.uk', 'netflix.com', 'facebook.com',
  'instagram.com', 'whatsapp.com', 'telegram.org', 'linkedin.com', 'dhl.com', 'fedex.com', 'ups.com', 'usps.com',
  'royalmail.com', 'indiapost.gov.in', 'onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com',
  'kotak.com', 'paytm.com', 'phonepe.com', 'pay.google.com', 'irctc.co.in', 'flipkart.com', 'chase.com',
  'wellsfargo.com', 'bankofamerica.com', 'citi.com', 'hsbc.com', 'barclays.co.uk', 'santander.co.uk', 'coinbase.com',
  'binance.com', 'metamask.io', 'steampowered.com', 'steamcommunity.com', 'adobe.com', 'dropbox.com', 'docusign.com',
  'docusign.net', 'incometax.gov.in', 'epfindia.gov.in', 'uidai.gov.in', 'gov.uk', 'irs.gov', 'github.com',
  'wikipedia.org', 'bbc.co.uk', 'nytimes.com', 'x.com', 'twitter.com',
]);

// Free URL-shortening services hide the real destination.
const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc',
  'rebrand.ly', 'bl.ink', 'v.gd', 'qr.co', 'shorte.st', 'adf.ly', 's.id', 't.ly', 'clck.ru', 'u.to',
]);

// TLDs with high abuse rates in public phishing feeds (Spamhaus / Interisle reports).
const RISKY_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'icu', 'click', 'link', 'live', 'rest', 'cam',
  'monster', 'quest', 'cyou', 'sbs', 'bond', 'cfd', 'loan', 'work', 'support', 'help', 'country', 'kim', 'online',
  'site', 'shop', 'store', 'win', 'bid', 'info', 'vip', 'lol', 'today', 'pw', 'cc', 'su',
]);

// Two-part public suffixes so "evil.co.uk" gives domain "evil.co.uk", not "co.uk".
const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.in', 'gov.in', 'org.in', 'net.in', 'ac.in', 'com.au', 'net.au', 'org.au',
  'co.nz', 'co.za', 'com.br', 'com.mx', 'co.jp', 'com.sg', 'com.my', 'com.pk', 'com.ng', 'com.cn', 'com.tr',
]);

const SUSPICIOUS_WORDS = ['login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'account', 'update', 'confirm',
  'banking', 'wallet', 'password', 'kyc', 'unlock', 'suspend', 'billing', 'invoice', 'refund', 'reward', 'bonus',
  'free', 'gift', 'claim', 'support', 'webscr', 'auth', 'recover', 'validate', 'redelivery', 'parcel', 'track'];

/**
 * extractUrls(text)
 * Finds links in free text. Recognises http(s) links, "www." links and bare
 * domains such as "sbi-kyc-update.xyz/login".
 * @param {string} text
 * @returns {string[]} unique URLs in order of appearance
 */
function extractUrls(text) {
  if (!text) return [];
  const re = /\b((?:https?:\/\/|www\.)[^\s<>"'()]+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?::\d+)?\/[^\s<>"'()]*|(?:[a-z0-9-]+\.)+(?:com|net|org|in|xyz|top|info|online|site|live|link|click|io|co|me|ly|gl|tk|ml|ga|cf|gq|shop|store|app|buzz|icu|vip|cc|pw)\b)/gi;
  const found = [];
  const seen = new Set();
  let m;
  while ((m = re.exec(String(text)))) {
    let u = m[1].replace(/[.,;:!?)\]]+$/, '');
    // skip e-mail addresses ("name@bank.com" matched as "bank.com")
    if (m.index > 0 && String(text)[m.index - 1] === '@') continue;
    if (/^\d+(\.\d+)+$/.test(u) && !/^https?:/i.test(u)) continue; // plain version numbers like 1.2.3
    const key = u.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      found.push(u);
    }
  }
  return found;
}

/**
 * parseUrl(raw)
 * Splits a URL into parts without relying on the platform URL class.
 * @param {string} raw
 * @returns {{raw,protocol,host,port,path,query,userinfo,domain,subdomain,tld,isIp}}
 */
function parseUrl(raw) {
  let s = String(raw).trim();
  let protocol = '';
  const pm = s.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (pm) {
    protocol = pm[1].toLowerCase();
    s = s.slice(pm[0].length);
  }
  const slash = s.search(/[/?#]/);
  let authority = slash === -1 ? s : s.slice(0, slash);
  const rest = slash === -1 ? '' : s.slice(slash);
  let userinfo = '';
  const at = authority.lastIndexOf('@');
  if (at !== -1) {
    userinfo = authority.slice(0, at);
    authority = authority.slice(at + 1);
  }
  let host = authority.toLowerCase();
  let port = '';
  const pmatch = host.match(/:(\d+)$/);
  if (pmatch) {
    port = pmatch[1];
    host = host.slice(0, -pmatch[0].length);
  }
  host = host.replace(/\.$/, '');
  const qIndex = rest.indexOf('?');
  const path = qIndex === -1 ? rest.split('#')[0] : rest.slice(0, qIndex);
  const query = qIndex === -1 ? '' : rest.slice(qIndex + 1).split('#')[0];
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(':');

  const labels = host.split('.');
  let domain = host;
  let tld = '';
  let subdomain = '';
  if (!isIp && labels.length >= 2) {
    const last2 = labels.slice(-2).join('.');
    const take = TWO_PART_SUFFIXES.has(last2) && labels.length >= 3 ? 3 : 2;
    domain = labels.slice(-take).join('.');
    tld = take === 3 ? last2 : labels[labels.length - 1];
    subdomain = labels.slice(0, -take).join('.');
  }
  return { raw: String(raw), protocol, host, port, path: path || '/', query, userinfo, domain, subdomain, tld, isIp };
}

/**
 * levenshtein(a, b)
 * Edit distance between two strings (number of single-character edits).
 * Used to detect look-alike domains such as "paypa1" or "amaz0n".
 */
function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

/**
 * shannonEntropy(str)
 * Randomness of the characters in a string. Machine-generated phishing
 * domains ("xk2j9qpz.top") have higher entropy than real words.
 */
function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const n of Object.values(freq)) {
    const p = n / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * isOfficialDomain(domain, host)
 * True if the host belongs to a known official brand domain.
 */
function isOfficialDomain(domain, host) {
  if (OFFICIAL_DOMAINS.has(domain) || OFFICIAL_DOMAINS.has(host)) return true;
  for (const d of OFFICIAL_DOMAINS) if (host.endsWith('.' + d)) return true;
  return false;
}

/**
 * urlFeatures(url)
 * Computes the explainable feature list for one URL.
 * Each feature: {id, value (0/1 or number), weight, reason}.
 * Only features that are "active" (value > 0) are returned.
 * @param {string} url
 * @returns {{parsed:object, features:Array}}
 */
function urlFeatures(url) {
  const p = parseUrl(url);
  const f = [];
  const add = (id, weight, reason) => f.push({ id, weight, reason });
  const official = isOfficialDomain(p.domain, p.host);
  const domainName = p.domain.split('.')[0] || '';
  const fullLower = p.raw.toLowerCase();

  if (p.isIp) add('ip_host', 2.2, 'The link uses a raw IP address instead of a website name.');
  if (p.userinfo) add('at_symbol', 2.0, 'The link contains "@", which hides the real destination after it.');
  if (p.host.startsWith('xn--') || p.host.includes('.xn--')) add('punycode', 1.8, 'The domain uses punycode (look-alike international characters).');
  if (SHORTENERS.has(p.host)) add('shortener', 1.2, 'The link is shortened, so the real destination is hidden.');
  if (p.tld && RISKY_TLDS.has(p.tld)) add('risky_tld', 1.3, `The ".${p.tld}" domain ending is frequently abused for scams.`);
  if (p.protocol === 'http') add('no_https', 0.6, 'The link is not encrypted (http instead of https).');
  if (p.port && !['80', '443'].includes(p.port)) add('odd_port', 1.0, `The link uses an unusual port (${p.port}).`);
  if (p.subdomain.split('.').filter(Boolean).length >= 3) add('many_subdomains', 1.0, 'The address has many sub-domains, often used to look like a real site.');
  if ((p.domain.match(/-/g) || []).length >= 2) add('hyphens', 0.9, 'The domain name contains several hyphens (e.g. "secure-login-bank").');
  if (/\d/.test(domainName) && !p.isIp) add('digits_in_domain', 0.5, 'The domain name contains digits.');
  if (p.raw.length > 90) add('long_url', 0.6, 'The link is unusually long.');
  if (/%[0-9a-f]{2}/i.test(p.path + p.query) && (p.path + p.query).match(/%[0-9a-f]{2}/gi).length > 3) add('encoded', 0.5, 'The link contains heavily encoded characters.');
  if (/\/\/.*\/\//.test(fullLower.replace(/^https?:\/\//, '//'))) add('double_slash_redirect', 0.8, 'The link contains a hidden redirect ("//" inside the path).');
  if (/\.(apk|exe|scr|bat|msi|jar)(\?|$)/i.test(p.path)) add('executable', 2.2, 'The link downloads an app / executable file.');
  if (!official && shannonEntropy(domainName) > 3.6 && domainName.length >= 10) add('random_domain', 0.8, 'The domain name looks randomly generated.');

  const words = SUSPICIOUS_WORDS.filter((w) => fullLower.includes(w));
  if (words.length && !official) add('suspicious_words', Math.min(0.5 + 0.3 * words.length, 1.6), `The link contains words used in phishing pages: ${words.slice(0, 4).join(', ')}.`);

  if (!official) {
    // brand name appearing outside the registered (real) domain
    const brandInWrongPlace = BRANDS.find((b) => (p.subdomain + '/' + p.path).includes(b) || (domainName.includes(b) && domainName !== b));
    if (brandInWrongPlace) add('brand_impersonation', 2.0, `The link mentions "${brandInWrongPlace}" but is NOT that company's official website.`);
    // typosquatting: domain one or two edits away from a brand
    const typo = BRANDS.find((b) => b.length >= 4 && domainName !== b && levenshtein(domainName, b) <= (b.length > 6 ? 2 : 1));
    if (typo) add('typosquat', 2.3, `The domain "${p.domain}" looks like a misspelling of "${typo}".`);
  }

  return { parsed: p, features: f, official };
}

const BIAS = -2.6; // base log-odds: an average URL with no risk features is safe

/**
 * scoreUrl(url, intel)
 * Produces the final probability that a URL is malicious.
 * Logistic model: p = sigmoid(BIAS + Σ weights). Threat-intelligence hits
 * (PhishTank / URLhaus / Google Safe Browsing / local blocklist) override the
 * score because they are confirmed reports.
 * @param {string} url
 * @param {{listed?:boolean, source?:string}} [intel] optional threat-intel result
 * @returns {{url, domain, score:number, label:string, reasons:string[], features:string[], official:boolean}}
 */
function scoreUrl(url, intel) {
  const { parsed, features, official } = urlFeatures(url);
  let z = BIAS + features.reduce((s, x) => s + x.weight, 0);
  if (official) z -= 2.0; // known-good domains get strong benefit of the doubt
  let score = 1 / (1 + Math.exp(-z));
  const reasons = features.map((x) => x.reason);
  if (intel && intel.listed) {
    score = Math.max(score, 0.98);
    reasons.unshift(`Listed as malicious by threat intelligence (${intel.source}).`);
  }
  const label = score >= 0.75 ? 'malicious' : score >= 0.45 ? 'suspicious' : 'safe';
  return {
    url,
    domain: parsed.host,
    score: Math.round(score * 1000) / 1000,
    label,
    reasons,
    features: features.map((x) => x.id),
    official,
  };
}

module.exports = { extractUrls, parseUrl, urlFeatures, scoreUrl, levenshtein, shannonEntropy, BRANDS, OFFICIAL_DOMAINS };
