package com.digitalsafetyguardian

/**
 * GuardianPrefs.kt
 * -----------------------------------------------------------------------------
 * Small wrapper around Android SharedPreferences.
 *
 * Used for three things:
 *  1. A simple key/value store for the JavaScript side (replaces the
 *     AsyncStorage library, so the app needs no extra dependency).
 *  2. The monitoring configuration written by JS (on/off + list of app
 *     packages to watch) which the NotificationListenerService reads.
 *  3. A "pending" queue of notifications that arrived when the JS engine
 *     could not be started; JS drains and analyses them on next launch.
 * -----------------------------------------------------------------------------
 */

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

object GuardianPrefs {
  private const val FILE = "guardian_store"
  private const val KEY_MONITORING = "native.monitoringEnabled"
  private const val KEY_PACKAGES = "native.monitoredPackages"
  private const val KEY_PENDING = "native.pendingQueue"
  private const val MAX_PENDING = 50

  /** prefs(context) – the app-private SharedPreferences file. */
  fun prefs(context: Context): SharedPreferences =
    context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

  /** getItem / setItem / removeItem – key/value storage used from JavaScript. */
  fun getItem(context: Context, key: String): String? = prefs(context).getString("js.$key", null)

  fun setItem(context: Context, key: String, value: String) {
    prefs(context).edit().putString("js.$key", value).apply()
  }

  fun removeItem(context: Context, key: String) {
    prefs(context).edit().remove("js.$key").apply()
  }

  /** setMonitoringConfig – saves whether monitoring is on and which packages to watch. */
  fun setMonitoringConfig(context: Context, enabled: Boolean, packages: List<String>) {
    prefs(context).edit()
      .putBoolean(KEY_MONITORING, enabled)
      .putString(KEY_PACKAGES, JSONArray(packages).toString())
      .apply()
  }

  fun isMonitoringEnabled(context: Context): Boolean = prefs(context).getBoolean(KEY_MONITORING, false)

  /** monitoredPackages – set of package names the user allowed us to analyse. */
  fun monitoredPackages(context: Context): Set<String> {
    val raw = prefs(context).getString(KEY_PACKAGES, "[]") ?: "[]"
    val arr = JSONArray(raw)
    return (0 until arr.length()).map { arr.getString(it) }.toSet()
  }

  /** addPending – stores a notification for later analysis by the JS engine. */
  @Synchronized
  fun addPending(context: Context, item: JSONObject) {
    val arr = JSONArray(prefs(context).getString(KEY_PENDING, "[]"))
    arr.put(item)
    // keep only the newest MAX_PENDING items
    val trimmed = JSONArray()
    val start = maxOf(0, arr.length() - MAX_PENDING)
    for (i in start until arr.length()) trimmed.put(arr.get(i))
    prefs(context).edit().putString(KEY_PENDING, trimmed.toString()).apply()
  }

  /** drainPending – returns all pending items as a JSON array string and clears the queue. */
  @Synchronized
  fun drainPending(context: Context): String {
    val raw = prefs(context).getString(KEY_PENDING, "[]") ?: "[]"
    prefs(context).edit().putString(KEY_PENDING, "[]").apply()
    return raw
  }
}
