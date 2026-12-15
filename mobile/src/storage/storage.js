/**
 * mobile/src/storage/storage.js
 * ----------------------------------------------------------------------------
 * Typed persistent storage for the app, built on the native key/value store.
 * Keeps: login session, settings, local detection history, device id and
 * a custom server address.
 *
 * Local history is the user's private record; only what they allow is synced.
 * ----------------------------------------------------------------------------
 */
import { getItem, setItem, removeItem } from '../native/guardian';
import { MAX_LOCAL_HISTORY } from '../config';

const KEYS = { auth: 'auth', settings: 'settings', history: 'history', deviceId: 'deviceId', apiBase: 'apiBaseUrl', onboarded: 'onboarded' };

export const DEFAULT_SETTINGS = {
  monitoring: false, // automatic notification analysis on/off
  channels: { sms: true, whatsapp: true, email: true, other: false },
  sensitivity: 'balanced', // 'low' | 'balanced' | 'high'
  syncEnabled: true, // upload threat metadata to the dashboard (when signed in)
  shareSnippets: false, // include a redacted text snippet in the upload
};

/** readJson(key, fallback) – parse JSON stored under key. */
async function readJson(key, fallback) {
  try {
    const raw = await getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}
/** writeJson(key, value) – store a value as JSON. */
const writeJson = (key, value) => setItem(key, JSON.stringify(value));

/* ----- auth ----- */
export const getAuth = () => readJson(KEYS.auth, null);
export const saveAuth = (auth) => writeJson(KEYS.auth, auth);
export const clearAuth = () => removeItem(KEYS.auth);

/* ----- settings ----- */
export async function getSettings() {
  const s = await readJson(KEYS.settings, {});
  return { ...DEFAULT_SETTINGS, ...s, channels: { ...DEFAULT_SETTINGS.channels, ...(s.channels || {}) } };
}
export const saveSettings = (s) => writeJson(KEYS.settings, s);

/* ----- onboarding flag ----- */
export async function isOnboarded() {
  return (await getItem(KEYS.onboarded)) === '1';
}
export const setOnboarded = () => setItem(KEYS.onboarded, '1');

/* ----- server address override ----- */
export const getApiBaseOverride = () => getItem(KEYS.apiBase);
export const setApiBaseOverride = (url) => (url ? setItem(KEYS.apiBase, url) : removeItem(KEYS.apiBase));

/* ----- device id ----- */
/** getDeviceId() – random id created once per installation (not a hardware id). */
export async function getDeviceId() {
  let id = await getItem(KEYS.deviceId);
  if (!id) {
    id = 'and-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
    await setItem(KEYS.deviceId, id);
  }
  return id;
}

/* ----- history (serialised updates so background + UI never overwrite each other) ----- */
let lock = Promise.resolve();

/** getHistory() – newest first. */
export const getHistory = () => readJson(KEYS.history, []);

/**
 * updateHistory(fn)
 * Runs fn(currentList) -> newList inside a lock, trims to MAX_LOCAL_HISTORY
 * and saves. Returns the saved list.
 */
export function updateHistory(fn) {
  const run = lock.then(async () => {
    const list = await getHistory();
    const next = (await fn(list)).slice(0, MAX_LOCAL_HISTORY);
    await writeJson(KEYS.history, next);
    return next;
  });
  lock = run.catch(() => {});
  return run;
}
