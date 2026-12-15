/**
 * mobile/src/context/AppContext.js
 * ----------------------------------------------------------------------------
 * Global app state shared by all screens (React Context):
 *   auth        – signed-in user + token (optional: protection works offline)
 *   settings    – monitoring + privacy preferences
 *   history     – local detection history
 *   permissions – notification access / alert permission status
 * plus the actions that change them (login, logout, toggle monitoring, ...).
 * ----------------------------------------------------------------------------
 */
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState, DeviceEventEmitter } from 'react-native';
import { api, ApiError } from '../api/client';
import { APP_VERSION, MONITORED_APPS } from '../config';
import * as storage from '../storage/storage';
import * as native from '../native/guardian';
import { HISTORY_CHANGED, handleNotification } from '../services/analysis';
import { syncPending } from '../services/sync';

const AppContext = createContext(null);

/** useApp() – hook used by screens to read state and call actions. */
export const useApp = () => useContext(AppContext);

/**
 * packagesFor(settings) – list of Android packages to monitor based on the
 * channel switches in Settings.
 */
export function packagesFor(settings) {
  return Object.entries(MONITORED_APPS)
    .filter(([group]) => settings.channels[group])
    .flatMap(([, info]) => Object.keys(info.packages));
}

export function AppProvider({ children }) {
  const [ready, setReady] = useState(false);
  const [auth, setAuth] = useState(null);
  const [settings, setSettings] = useState(storage.DEFAULT_SETTINGS);
  const [history, setHistory] = useState([]);
  const [onboarded, setOnboardedState] = useState(false);
  const [permissions, setPermissions] = useState({ notificationAccess: false, postNotifications: false, listenerConnected: false });
  const [syncState, setSyncState] = useState({ busy: false, error: null, lastAt: null });
  const settingsRef = useRef(settings);
  settingsRef.current = settings;

  /** refreshPermissions() – re-check permissions (after returning from system settings). */
  const refreshPermissions = useCallback(async () => {
    const [notificationAccess, postNotifications, listenerConnected] = await Promise.all([
      native.hasNotificationAccess(),
      native.hasPostNotificationPermission(),
      native.isListenerConnected(),
    ]);
    setPermissions({ notificationAccess, postNotifications, listenerConnected });
    return { notificationAccess, postNotifications };
  }, []);

  /** reloadHistory() – read local history from storage. */
  const reloadHistory = useCallback(async () => setHistory(await storage.getHistory()), []);

  /** runSync() – upload unsynced detections, tracking busy / error state for the UI. */
  const runSync = useCallback(async () => {
    setSyncState((s) => ({ ...s, busy: true, error: null }));
    try {
      const r = await syncPending();
      setSyncState({ busy: false, error: null, lastAt: new Date().toISOString(), lastResult: r });
      await reloadHistory();
      return r;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        await storage.clearAuth();
        setAuth(null);
      }
      setSyncState((s) => ({ ...s, busy: false, error: e.message }));
      return null;
    }
  }, [reloadHistory]);

  /** processQueued() – analyse notifications the native fallback queued. */
  const processQueued = useCallback(async () => {
    const queued = await native.drainPendingNotifications();
    for (const n of queued) await handleNotification(n).catch(() => {});
    if (queued.length) await reloadHistory();
  }, [reloadHistory]);

  // ---- Initial load ----
  useEffect(() => {
    (async () => {
      const [a, s, h, ob] = await Promise.all([storage.getAuth(), storage.getSettings(), storage.getHistory(), storage.isOnboarded()]);
      setAuth(a);
      setSettings(s);
      setHistory(h);
      setOnboardedState(ob || !!a);
      await native.setMonitoringConfig(s.monitoring, packagesFor(s));
      await refreshPermissions();
      setReady(true);
      processQueued();
      if (a) runSync();
    })();
  }, [refreshPermissions, processQueued, runSync]);

  // ---- When the app returns to the foreground: refresh everything ----
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        refreshPermissions();
        processQueued();
        reloadHistory();
        runSync();
      }
    });
    const h = DeviceEventEmitter.addListener(HISTORY_CHANGED, reloadHistory);
    return () => {
      sub.remove();
      h.remove();
    };
  }, [refreshPermissions, processQueued, reloadHistory, runSync]);

  /** updateSettings(changes) – save settings and push monitoring config to native code. */
  const updateSettings = useCallback(async (changes) => {
    const next = { ...settingsRef.current, ...changes, channels: { ...settingsRef.current.channels, ...(changes.channels || {}) } };
    setSettings(next);
    await storage.saveSettings(next);
    await native.setMonitoringConfig(next.monitoring, packagesFor(next));
    return next;
  }, []);

  /** registerDevice() – tell the backend about this phone (Module 1). */
  const registerDevice = useCallback(async () => {
    const info = await native.getDeviceInfo();
    return api.registerDevice({
      deviceId: await storage.getDeviceId(),
      name: `${info.manufacturer || ''} ${info.model || 'Android'}`.trim(),
      platform: 'android',
      osVersion: String(info.osVersion || ''),
      appVersion: APP_VERSION,
      monitoring: settingsRef.current.monitoring,
    });
  }, []);

  /** signIn / signUp – authenticate, save the session, register device, sync. */
  const finishAuth = useCallback(
    async (data) => {
      const session = { token: data.token, user: data.user };
      await storage.saveAuth(session);
      await storage.setOnboarded();
      setAuth(session);
      setOnboardedState(true);
      registerDevice().catch(() => {});
      // keep the server's privacy settings in step with the phone's
      api.updateMe({ settings: { syncEnabled: settingsRef.current.syncEnabled, shareSnippets: settingsRef.current.shareSnippets } }).catch(() => {});
      runSync();
    },
    [registerDevice, runSync],
  );
  const signIn = useCallback(async (email, password) => finishAuth(await api.login(email, password)), [finishAuth]);
  const signUp = useCallback(async (name, email, password) => finishAuth(await api.register(name, email, password)), [finishAuth]);

  /** signOut() – forget the session (local history stays on the phone). */
  const signOut = useCallback(async () => {
    await storage.clearAuth();
    setAuth(null);
  }, []);

  /** skipAccount() – use the app offline without an account. */
  const skipAccount = useCallback(async () => {
    await storage.setOnboarded();
    setOnboardedState(true);
  }, []);

  /** deleteAccount() – delete the account and all server data, then sign out. */
  const deleteAccount = useCallback(async () => {
    await api.deleteAccount();
    await updateHistoryFlags({ synced: false });
    await signOut();
  }, [signOut]);

  /** updateHistoryFlags(changes) – mark all local items (e.g. unsynced). */
  async function updateHistoryFlags(changes) {
    await storage.updateHistory((list) => list.map((h) => ({ ...h, ...changes })));
    await reloadHistory();
  }

  /** deleteHistoryItem(id) / clearHistory() – local history management. */
  const deleteHistoryItem = useCallback(
    async (id) => {
      await storage.updateHistory((list) => list.filter((h) => h.id !== id));
      await reloadHistory();
    },
    [reloadHistory],
  );
  const clearHistory = useCallback(async () => {
    await storage.updateHistory(() => []);
    await reloadHistory();
  }, [reloadHistory]);

  /** setFeedback(id, feedback) – user says "correct" or "false alarm". */
  const setFeedback = useCallback(
    async (id, feedback) => {
      await storage.updateHistory((list) => list.map((h) => (h.id === id ? { ...h, feedback } : h)));
      await reloadHistory();
    },
    [reloadHistory],
  );

  const value = useMemo(
    () => ({
      ready, auth, settings, history, permissions, syncState, onboarded,
      refreshPermissions, reloadHistory, updateSettings, signIn, signUp, signOut, skipAccount,
      deleteAccount, deleteHistoryItem, clearHistory, setFeedback, runSync, registerDevice,
    }),
    [ready, auth, settings, history, permissions, syncState, onboarded, refreshPermissions, reloadHistory, updateSettings, signIn, signUp, signOut, skipAccount, deleteAccount, deleteHistoryItem, clearHistory, setFeedback, runSync, registerDevice],
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}
