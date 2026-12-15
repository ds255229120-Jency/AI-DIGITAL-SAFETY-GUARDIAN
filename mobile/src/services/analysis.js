/**
 * mobile/src/services/analysis.js
 * ----------------------------------------------------------------------------
 * On-device threat analysis (Modules 3–7).
 *
 * analyzeContent()     – runs the shared engine locally (no network needed).
 * handleNotification() – full pipeline for one captured notification:
 *      engine -> decide using the user's sensitivity -> save to local history
 *      -> show Android alert -> queue for sync.
 * ----------------------------------------------------------------------------
 */
import { DeviceEventEmitter } from 'react-native';
import engine from '../../../engine';
import { MONITORED_APPS } from '../config';
import { getSettings, updateHistory } from '../storage/storage';
import { showThreatAlert } from '../native/guardian';

export const HISTORY_CHANGED = 'guardian.historyChanged';

/**
 * channelForPackage(pkg) – maps an Android package to a channel + app name.
 * @returns {{channel:string, appName:string}}
 */
export function channelForPackage(pkg) {
  for (const [group, info] of Object.entries(MONITORED_APPS)) {
    if (info.packages[pkg]) {
      const channel = group === 'other' ? 'notification' : group;
      return { channel, appName: info.packages[pkg] };
    }
  }
  return { channel: 'notification', appName: pkg };
}

/**
 * alertThreshold(sensitivity)
 * The engine's validation-optimised threshold, shifted by user preference:
 *   high     -> warn earlier (more alerts, more false alarms)
 *   balanced -> optimised value
 *   low      -> only clearer threats
 */
export function alertThreshold(sensitivity) {
  const base = engine.getConfig().alertThreshold || 0.4;
  if (sensitivity === 'high') return base * 0.8;
  if (sensitivity === 'low') return base + (1 - base) * 0.35;
  return base;
}

/**
 * analyzeContent(input)
 * Synchronous local analysis with the shared engine.
 * @param {{channel, text?, url?, sender?, from?, subject?}} input
 */
export function analyzeContent(input) {
  return engine.analyze(input);
}

/**
 * toHistoryItem(result, meta)
 * Converts an engine result into a privacy-friendly history record
 * (redacted snippet + hash, never the full message).
 */
export function toHistoryItem(result, { text, sender, appName, packageName, source }) {
  const { redact, maskSender, contentHash } = engine.privacy;
  return {
    id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
    source: source || 'notification', // 'notification' | 'manual'
    channel: result.channel,
    sourceApp: appName || '',
    packageName: packageName || '',
    sender: maskSender(sender),
    riskScore: result.riskScore,
    level: result.level,
    category: result.category,
    reasons: result.reasons,
    recommendations: result.recommendations,
    urls: result.urls.map((u) => ({ domain: u.domain, score: u.score, label: u.label })),
    snippet: redact(text, 200),
    contentHash: contentHash(text),
    detectedAt: new Date().toISOString(),
    engineVersion: result.engineVersion,
    synced: false,
    feedback: '',
  };
}

/** addToHistory(item) – saves and notifies open screens to refresh. */
export async function addToHistory(item) {
  await updateHistory((list) => {
    // skip exact duplicates seen in the last 10 minutes
    const dup = list.find((x) => x.contentHash === item.contentHash && Date.now() - Date.parse(x.detectedAt) < 600000);
    return dup ? list : [item, ...list];
  });
  DeviceEventEmitter.emit(HISTORY_CHANGED);
}

/**
 * handleNotification(data)
 * Called by the Headless JS task (and for queued notifications).
 * @param {{packageName:string, title:string, text:string, subText?:string}} data
 * @returns {Promise<object|null>} the saved history item, or null if safe / ignored
 */
export async function handleNotification(data) {
  const settings = await getSettings();
  if (!settings.monitoring || !data || !data.text) return null;
  const { channel, appName } = channelForPackage(data.packageName);

  // For e-mail apps the notification title is usually the sender and the
  // first text line the subject.
  const input =
    channel === 'email'
      ? { channel, from: data.title, subject: '', text: data.text }
      : { channel, sender: data.title, text: data.text };

  const result = analyzeContent(input);
  if (result.risk < alertThreshold(settings.sensitivity)) return null; // safe enough – store nothing

  const item = toHistoryItem(result, { text: data.text, sender: data.title, appName, packageName: data.packageName });
  await addToHistory(item);

  const lvl = result.level;
  const title = `${lvl === 'CRITICAL' ? '⛔' : '⚠'} ${lvl.charAt(0) + lvl.slice(1).toLowerCase()} risk: possible ${result.category} (${appName})`;
  const body = `${result.reasons[0]}\n👉 ${result.recommendations[0]}`;
  await showThreatAlert(Math.floor(Math.random() * 1e9), title, body, lvl);
  return item;
}
