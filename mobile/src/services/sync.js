/**
 * mobile/src/services/sync.js
 * ----------------------------------------------------------------------------
 * Uploads user-approved threat METADATA to the backend so it appears on the
 * web dashboard (Module 8/9). Never uploads raw message text; a redacted
 * snippet is only included when the user enabled "Share snippets".
 * Safe to call often: the server ignores items it already has (clientId).
 * ----------------------------------------------------------------------------
 */
import { api } from '../api/client';
import { getAuth, getDeviceId, getSettings, getHistory, updateHistory } from '../storage/storage';

let running = null;

/**
 * syncPending()
 * @returns {Promise<{synced:number, skipped?:string}>}
 */
export function syncPending() {
  if (running) return running; // avoid parallel syncs
  running = (async () => {
    const [auth, settings] = await Promise.all([getAuth(), getSettings()]);
    if (!auth || !auth.token) return { synced: 0, skipped: 'not signed in' };
    if (!settings.syncEnabled) return { synced: 0, skipped: 'sync disabled' };
    const pending = (await getHistory()).filter((h) => !h.synced).slice(0, 200);
    if (!pending.length) return { synced: 0 };

    const deviceId = await getDeviceId();
    const items = pending.map((h) => ({
      clientId: h.id,
      channel: h.channel,
      sourceApp: h.sourceApp,
      sender: h.sender,
      riskScore: h.riskScore,
      level: h.level,
      category: h.category,
      reasons: h.reasons,
      urls: h.urls,
      snippet: settings.shareSnippets ? h.snippet : '',
      contentHash: h.contentHash,
      detectedAt: h.detectedAt,
      engineVersion: h.engineVersion,
      feedback: h.feedback,
    }));
    const res = await api.syncThreats(deviceId, items);
    const done = new Set(res.syncedClientIds || pending.map((p) => p.id));
    await updateHistory((list) => list.map((h) => (done.has(h.id) ? { ...h, synced: true } : h)));
    return { synced: done.size };
  })().finally(() => {
    running = null;
  });
  return running;
}
