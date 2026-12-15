/**
 * mobile/src/native/guardian.js
 * ----------------------------------------------------------------------------
 * JavaScript wrapper around the Kotlin native module "GuardianNative"
 * (android/app/src/main/java/com/digitalsafetyguardian/GuardianModule.kt).
 *
 * If the native module is missing (e.g. running in a JS-only environment),
 * safe fallbacks are used so the UI still works (in-memory storage, no alerts).
 * ----------------------------------------------------------------------------
 */
import { NativeModules, PermissionsAndroid, Platform } from 'react-native';

const Native = NativeModules.GuardianNative;
const memory = {};

export const isNativeAvailable = !!Native;

/** getItem(key) – read a string from persistent storage (SharedPreferences). */
export function getItem(key) {
  return Native ? Native.getItem(key) : Promise.resolve(memory[key] ?? null);
}
/** setItem(key, value) – write a string to persistent storage. */
export function setItem(key, value) {
  if (!Native) {
    memory[key] = value;
    return Promise.resolve(true);
  }
  return Native.setItem(key, value);
}
/** removeItem(key) – delete a key. */
export function removeItem(key) {
  if (!Native) {
    delete memory[key];
    return Promise.resolve(true);
  }
  return Native.removeItem(key);
}

/** hasNotificationAccess() – has the user enabled Notification access for us? */
export async function hasNotificationAccess() {
  return Native ? Native.isNotificationAccessGranted() : false;
}
/** openNotificationAccessSettings() – jump to the system toggle for our listener. */
export function openNotificationAccessSettings() {
  return Native ? Native.openNotificationAccessSettings() : Promise.resolve(false);
}
/** openAppSettings() – open the app's system info page (battery / permissions). */
export function openAppSettings() {
  return Native ? Native.openAppSettings() : Promise.resolve(false);
}
/** isListenerConnected() – is the listener service currently bound by Android? */
export function isListenerConnected() {
  return Native ? Native.isListenerConnected() : Promise.resolve(false);
}
/** setMonitoringConfig(enabled, packages[]) – tell the native listener what to watch. */
export function setMonitoringConfig(enabled, packages) {
  return Native ? Native.setMonitoringConfig(!!enabled, JSON.stringify(packages)) : Promise.resolve(false);
}
/** showThreatAlert(id, title, body, level) – post an Android security alert notification. */
export function showThreatAlert(id, title, body, level) {
  return Native ? Native.showThreatAlert(id, title, body, level) : Promise.resolve(false);
}
/** drainPendingNotifications() – notifications queued natively while JS was unavailable. */
export async function drainPendingNotifications() {
  if (!Native) return [];
  try {
    return JSON.parse(await Native.drainPendingNotifications());
  } catch {
    return [];
  }
}
/** getDeviceInfo() – model, manufacturer, Android version. */
export async function getDeviceInfo() {
  if (!Native) return { model: 'Unknown', manufacturer: '', osVersion: String(Platform.Version), sdk: Platform.Version };
  return Native.getDeviceInfo();
}
/** getLaunchTab() – "history" if the app was opened from a security alert. */
export function getLaunchTab() {
  return Native ? Native.getLaunchTab() : Promise.resolve(null);
}

/**
 * hasPostNotificationPermission() / requestPostNotificationPermission()
 * Android 13+ requires the POST_NOTIFICATIONS runtime permission for us to
 * SHOW alerts (this is separate from Notification access, which lets us READ).
 */
export async function hasPostNotificationPermission() {
  if (Platform.OS !== 'android' || Platform.Version < 33) return true;
  return PermissionsAndroid.check('android.permission.POST_NOTIFICATIONS');
}
export async function requestPostNotificationPermission() {
  if (Platform.OS !== 'android' || Platform.Version < 33) return true;
  const r = await PermissionsAndroid.request('android.permission.POST_NOTIFICATIONS');
  return r === PermissionsAndroid.RESULTS.GRANTED;
}
