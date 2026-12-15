package com.digitalsafetyguardian

/**
 * AlertNotifier.kt
 * -----------------------------------------------------------------------------
 * Module 7 – Real-Time Security Alerts.
 * Creates the "Security alerts" notification channel and shows a warning
 * notification with the risk level, category and top reason. Tapping it
 * opens the app on the History screen.
 * -----------------------------------------------------------------------------
 */

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

object AlertNotifier {
  const val CHANNEL_ID = "guardian_security_alerts"

  /** ensureChannel – Android 8+ requires a channel before posting notifications. */
  fun ensureChannel(context: Context) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
      if (manager.getNotificationChannel(CHANNEL_ID) == null) {
        val channel = NotificationChannel(CHANNEL_ID, "Security alerts", NotificationManager.IMPORTANCE_HIGH)
        channel.description = "Warnings about scam, phishing and malicious messages"
        channel.enableVibration(true)
        channel.lightColor = Color.RED
        manager.createNotificationChannel(channel)
      }
    }
  }

  /**
   * show – posts a security alert.
   * @param id     unique number so several alerts can be shown at once
   * @param title  e.g. "⚠ High risk: Phishing"
   * @param body   short explanation + advice
   * @param level  CRITICAL / HIGH / MEDIUM / LOW (controls colour)
   * @return true if the notification was posted (permission granted)
   */
  fun show(context: Context, id: Int, title: String, body: String, level: String): Boolean {
    ensureChannel(context)
    if (Build.VERSION.SDK_INT >= 33 &&
      ContextCompat.checkSelfPermission(context, android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    ) {
      return false
    }
    val intent = Intent(context, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
      putExtra("openTab", "history")
    }
    val pending = PendingIntent.getActivity(
      context, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )
    val color = when (level) {
      "CRITICAL" -> Color.parseColor("#DC3C3D")
      "HIGH" -> Color.parseColor("#F18A59")
      "MEDIUM" -> Color.parseColor("#FBB315")
      else -> Color.parseColor("#1B64BE")
    }
    val notification = NotificationCompat.Builder(context, CHANNEL_ID)
      .setSmallIcon(android.R.drawable.ic_dialog_alert)
      .setContentTitle(title)
      .setContentText(body)
      .setStyle(NotificationCompat.BigTextStyle().bigText(body))
      .setColor(color)
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
      .setAutoCancel(true)
      .setContentIntent(pending)
      .build()
    return try {
      NotificationManagerCompat.from(context).notify(id, notification)
      true
    } catch (e: SecurityException) {
      false
    }
  }
}
