/**
 * backend/src/services/threatIntel.js
 * ----------------------------------------------------------------------------
 * Threat-intelligence lookups for URLs (Module 4, "check available threat
 * intelligence sources").
 *
 * Sources (each optional, used only if configured):
 *   1. Local blocklist  – backend/data/blocklist.txt (one domain or URL per
 *                         line). You can paste PhishTank / URLhaus / OpenPhish
 *                         exports here.
 *   2. Google Safe Browsing v4 (GOOGLE_SAFE_BROWSING_KEY)
 *   3. URLhaus API by abuse.ch (URLHAUS_AUTH_KEY)
 *
 * Privacy: only the URL is sent to these services, never the message text.
 * Results are cached for 1 hour; every call has a 3 s timeout so a slow
 * provider can never block the user.
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');
const config = require('../config');
const { parseUrl } = require('../../../engine/urlAnalyzer');

const CACHE_TTL = 60 * 60 * 1000;
const cache = new Map();
let blocklist = new Set();
let blocklistLoadedAt = 0;

/**
 * loadBlocklist()
 * Reads blocklist.txt (re-read at most every 5 minutes so edits apply
 * without a restart).
 */
function loadBlocklist() {
  if (Date.now() - blocklistLoadedAt < 5 * 60 * 1000) return blocklist;
  blocklistLoadedAt = Date.now();
  const files = [path.join(__dirname, '..', '..', 'data', 'blocklist.txt'), path.join(config.dataDir, 'blocklist.txt')];
  const set = new Set();
  for (const f of files) {
    if (!fs.existsSync(f)) continue;
    fs.readFileSync(f, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim().toLowerCase())
      .filter((l) => l && !l.startsWith('#'))
      .forEach((l) => set.add(l.replace(/^https?:\/\//, '').replace(/\/$/, '')));
  }
  blocklist = set;
  return blocklist;
}

/**
 * fetchJson(url, options) – fetch with timeout; returns parsed JSON or null.
 */
async function fetchJson(url, options = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 3000);
  try {
    const res = await fetch(url, { ...options, signal: ctrl.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * checkGoogleSafeBrowsing(urls) – returns Set of URLs flagged by Google.
 */
async function checkGoogleSafeBrowsing(urls) {
  if (!config.googleSafeBrowsingKey || !urls.length) return new Set();
  const body = {
    client: { clientId: 'digital-safety-guardian', clientVersion: '1.0.0' },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: urls.map((url) => ({ url })),
    },
  };
  const data = await fetchJson(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${config.googleSafeBrowsingKey}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return new Set(((data && data.matches) || []).map((m) => m.threat.url));
}

/**
 * checkUrlhaus(url) – true if URLhaus lists the URL as malware distribution.
 */
async function checkUrlhaus(url) {
  if (!config.urlhausAuthKey) return false;
  const data = await fetchJson('https://urlhaus-api.abuse.ch/v1/url/', {
    method: 'POST',
    headers: { 'Auth-Key': config.urlhausAuthKey, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ url }).toString(),
  });
  return !!(data && data.query_status === 'ok');
}

/**
 * lookup(urls)
 * Checks every URL against all configured sources.
 * @param {string[]} urls
 * @returns {Promise<Object<string,{listed:boolean, source:string}>>} keyed by URL
 */
async function lookup(urls) {
  const result = {};
  const list = loadBlocklist();
  const pending = [];
  for (const u of urls) {
    const cached = cache.get(u);
    if (cached && Date.now() - cached.at < CACHE_TTL) {
      result[u] = cached.value;
      continue;
    }
    const p = parseUrl(u);
    const bare = (p.host + p.path).replace(/\/$/, '');
    if (list.has(p.host) || list.has(p.domain) || list.has(bare)) {
      result[u] = { listed: true, source: 'local blocklist' };
      cache.set(u, { at: Date.now(), value: result[u] });
      continue;
    }
    pending.push(u);
  }
  if (pending.length) {
    const normalised = pending.map((u) => (/^https?:\/\//i.test(u) ? u : 'http://' + u));
    const [gsb, urlhaus] = await Promise.all([
      checkGoogleSafeBrowsing(normalised),
      Promise.all(normalised.map((u) => checkUrlhaus(u))),
    ]);
    pending.forEach((u, i) => {
      let value = { listed: false, source: '' };
      if (gsb.has(normalised[i])) value = { listed: true, source: 'Google Safe Browsing' };
      else if (urlhaus[i]) value = { listed: true, source: 'URLhaus' };
      result[u] = value;
      cache.set(u, { at: Date.now(), value });
    });
  }
  return result;
}

/** sources() – which intel sources are active (shown on the dashboard). */
function sources() {
  return {
    localBlocklist: loadBlocklist().size,
    googleSafeBrowsing: !!config.googleSafeBrowsingKey,
    urlhaus: !!config.urlhausAuthKey,
  };
}

module.exports = { lookup, sources };
