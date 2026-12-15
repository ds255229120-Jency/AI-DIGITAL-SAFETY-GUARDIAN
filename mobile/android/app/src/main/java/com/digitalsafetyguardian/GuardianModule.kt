package com.digitalsafetyguardian

/**
 * GuardianModule.kt
 * -----------------------------------------------------------------------------
 * Native module exposed to JavaScript as NativeModules.GuardianNative.
 * Every method is asynchronous and returns a Promise in JS.
 *
 *  isNotificationAccessGranted()  -> boolean
 *  openNotificationAccessSettings()
 *  isListenerConnected()          -> boolean (service bound by Android)
 *  setMonitoringConfig(enabled, packagesJson)
 *  showThreatAlert(id, title, body, level) -> boolean (posted?)
 *  getItem(key) / setItem(key, value) / removeItem(key)  (key/value storage)
 *  drainPendingNotifications()    -> JSON string of queued notifications
 *  getDeviceInfo()                -> {model, manufacturer, osVersion, sdk}
 *  getLaunchTab()                 -> tab requested by a tapped alert, or null
 *  openAppSettings()              -> app details page (battery / permissions)
 * -----------------------------------------------------------------------------
 */

import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import org.json.JSONArray

class GuardianModule(private val reactContext: ReactApplicationContext) : ReactContextBaseJavaModule(reactContext) {

  override fun getName(): String = NAME

  /** True when the user enabled Notification access for this app. */
  @ReactMethod
  fun isNotificationAccessGranted(promise: Promise) {
    val enabled = NotificationManagerCompat.getEnabledListenerPackages(reactContext).contains(reactContext.packageName)
    promise.resolve(enabled)
  }

  /** Opens the system screen where the user can grant Notification access. */
  @ReactMethod
  fun openNotificationAccessSettings(promise: Promise) {
    try {
      val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS).putExtra(
          Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME,
          ComponentName(reactContext, GuardianNotificationListener::class.java).flattenToString()
        )
      } else {
        Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS")
      }
      intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      reactContext.startActivity(intent)
      promise.resolve(true)
    } catch (e: Exception) {
      // Some phones do not support the detail screen – open the general list instead
      try {
        reactContext.startActivity(Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        promise.resolve(true)
      } catch (e2: Exception) {
        promise.reject("E_SETTINGS", "Could not open notification access settings", e2)
      }
    }
  }

  /** Opens this app's system "App info" page (permissions, battery settings). */
  @ReactMethod
  fun openAppSettings(promise: Promise) {
    try {
      val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + reactContext.packageName))
      intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      reactContext.startActivity(intent)
      promise.resolve(true)
    } catch (e: Exception) {
      promise.reject("E_SETTINGS", "Could not open app settings", e)
    }
  }

  /** Whether Android has currently bound our listener service. */
  @ReactMethod
  fun isListenerConnected(promise: Promise) {
    promise.resolve(GuardianNotificationListener.connected)
  }

  /**
   * Saves monitoring on/off and the list of package names to analyse.
   * @param packagesJson JSON array string, e.g. ["com.whatsapp","com.google.android.apps.messaging"]
   */
  @ReactMethod
  fun setMonitoringConfig(enabled: Boolean, packagesJson: String, promise: Promise) {
    try {
      val arr = JSONArray(packagesJson)
      val list = (0 until arr.length()).map { arr.getString(it) }
      GuardianPrefs.setMonitoringConfig(reactContext, enabled, list)
      promise.resolve(true)
    } catch (e: Exception) {
      promise.reject("E_CONFIG", "Invalid monitoring configuration", e)
    }
  }

  /** Shows a security alert notification. Resolves false if notifications are blocked. */
  @ReactMethod
  fun showThreatAlert(id: Double, title: String, body: String, level: String, promise: Promise) {
    promise.resolve(AlertNotifier.show(reactContext, id.toInt(), title, body, level))
  }

  @ReactMethod
  fun getItem(key: String, promise: Promise) {
    promise.resolve(GuardianPrefs.getItem(reactContext, key))
  }

  @ReactMethod
  fun setItem(key: String, value: String, promise: Promise) {
    GuardianPrefs.setItem(reactContext, key, value)
    promise.resolve(true)
  }

  @ReactMethod
  fun removeItem(key: String, promise: Promise) {
    GuardianPrefs.removeItem(reactContext, key)
    promise.resolve(true)
  }

  /** Returns and clears notifications queued while the JS engine was unavailable. */
  @ReactMethod
  fun drainPendingNotifications(promise: Promise) {
    promise.resolve(GuardianPrefs.drainPending(reactContext))
  }

  /** Basic device information used for device registration. */
  @ReactMethod
  fun getDeviceInfo(promise: Promise) {
    val map = Arguments.createMap()
    map.putString("model", Build.MODEL)
    map.putString("manufacturer", Build.MANUFACTURER)
    map.putString("osVersion", Build.VERSION.RELEASE)
    map.putInt("sdk", Build.VERSION.SDK_INT)
    promise.resolve(map)
  }

  /** If the app was opened by tapping a security alert, returns "history". */
  @ReactMethod
  fun getLaunchTab(promise: Promise) {
    val activity = reactContext.currentActivity
    val tab = activity?.intent?.getStringExtra("openTab")
    activity?.intent?.removeExtra("openTab")
    promise.resolve(tab)
  }

  companion object {
    const val NAME = "GuardianNative"
  }
}
