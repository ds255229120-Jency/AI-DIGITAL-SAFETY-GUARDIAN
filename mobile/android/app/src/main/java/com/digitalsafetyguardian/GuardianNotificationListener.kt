package com.digitalsafetyguardian

/**
 * GuardianNotificationListener.kt
 * -----------------------------------------------------------------------------
 * Module 2 – Automatic Notification Monitoring.
 *
 * Android calls onNotificationPosted() for every notification once the user
 * has enabled "Notification access" for this app (Settings > Apps > Special
 * app access > Notification access). We:
 *   1. ignore everything unless monitoring is ON and the app (package) is one
 *      the user selected (SMS, WhatsApp, Gmail, ...) – privacy by design;
 *   2. skip summaries / ongoing / our own notifications and duplicates;
 *   3. pass title + text to the JavaScript engine via a Headless JS task.
 *      Content is analysed ON THE DEVICE; nothing is uploaded here.
 *
 * Note: Android only exposes what the notification shows. If a messaging app
 * hides message content (e.g. "1 new message"), there is nothing to analyse.
 * -----------------------------------------------------------------------------
 */

import android.app.Notification
import android.content.Intent
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import com.facebook.react.HeadlessJsTaskService
import org.json.JSONObject

class GuardianNotificationListener : NotificationListenerService() {

  companion object {
    private const val TAG = "GuardianListener"
    /** recently seen notification fingerprints, to avoid analysing re-posts */
    private val recent = LinkedHashSet<Int>()
    @Volatile var connected = false
  }

  override fun onListenerConnected() {
    super.onListenerConnected()
    connected = true
    AlertNotifier.ensureChannel(this)
  }

  override fun onListenerDisconnected() {
    connected = false
    super.onListenerDisconnected()
  }

  /**
   * onNotificationPosted – entry point for every new notification.
   */
  override fun onNotificationPosted(sbn: StatusBarNotification?) {
    if (sbn == null) return
    try {
      if (!GuardianPrefs.isMonitoringEnabled(this)) return
      val pkg = sbn.packageName ?: return
      if (pkg == packageName) return // never analyse our own alerts
      if (!GuardianPrefs.monitoredPackages(this).contains(pkg)) return

      val n = sbn.notification ?: return
      if (n.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
      if (n.flags and Notification.FLAG_ONGOING_EVENT != 0) return

      val extras: Bundle = n.extras ?: return
      val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
      val big = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
      val text = big ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: ""
      val lines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
      val sub = extras.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString() ?: ""
      val body = if (text.isBlank() && lines != null) lines.joinToString("\n") else text

      if (body.isBlank() || body.length < 8) return
      if (Regex("^\\d+ new messages?( from \\d+ chats?)?$", RegexOption.IGNORE_CASE).matches(body.trim())) return

      // de-duplicate: same app + title + text seen recently
      val fingerprint = (pkg + "|" + title + "|" + body).hashCode()
      synchronized(recent) {
        if (recent.contains(fingerprint)) return
        recent.add(fingerprint)
        if (recent.size > 200) recent.remove(recent.first())
      }

      dispatch(pkg, title, body, sub, sbn.postTime)
    } catch (e: Exception) {
      Log.w(TAG, "Failed to process notification", e)
    }
  }

  /**
   * dispatch – starts the Headless JS analysis. If Android refuses to start
   * the service (background restrictions), fall back to QuickScan + queue.
   */
  private fun dispatch(pkg: String, title: String, body: String, sub: String, postTime: Long) {
    val intent = Intent(this, ThreatAnalysisTaskService::class.java).apply {
      putExtra("packageName", pkg)
      putExtra("title", title)
      putExtra("text", body)
      putExtra("subText", sub)
      putExtra("postedAt", postTime.toDouble())
    }
    try {
      HeadlessJsTaskService.acquireWakeLockNow(this)
      startService(intent)
    } catch (e: Exception) {
      Log.w(TAG, "Headless task could not start, using QuickScan fallback", e)
      val item = JSONObject()
        .put("packageName", pkg).put("title", title).put("text", body)
        .put("subText", sub).put("postedAt", postTime.toDouble())
      GuardianPrefs.addPending(this, item)
      if (QuickScan.isSuspicious(body)) {
        AlertNotifier.show(
          this, fingerprintId(pkg, body),
          "⚠ Possible scam message",
          "A message from ${if (title.isNotBlank()) title else "an app"} looks suspicious. Do not click links or share codes. Open Safety Guardian for details.",
          "HIGH"
        )
      }
    }
  }

  private fun fingerprintId(pkg: String, body: String): Int = (pkg + body).hashCode() and 0x7fffffff
}
