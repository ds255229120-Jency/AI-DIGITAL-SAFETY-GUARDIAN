package com.digitalsafetyguardian

/**
 * ThreatAnalysisTaskService.kt
 * -----------------------------------------------------------------------------
 * Headless JS service. When started with a notification in its Intent extras,
 * React Native runs the JavaScript task "GuardianAnalyzeNotification"
 * (registered in mobile/index.js) – even if the app UI is closed. The task
 * runs the detection engine on-device and shows an alert when needed.
 * -----------------------------------------------------------------------------
 */

import android.content.Intent
import com.facebook.react.HeadlessJsTaskService
import com.facebook.react.bridge.Arguments
import com.facebook.react.jstasks.HeadlessJsTaskConfig

class ThreatAnalysisTaskService : HeadlessJsTaskService() {

  /**
   * getTaskConfig – builds the task: name, data passed to JS, a 15 s timeout,
   * and allowedInForeground=true so it also runs while the app is open.
   */
  override fun getTaskConfig(intent: Intent?): HeadlessJsTaskConfig? {
    val extras = intent?.extras ?: return null
    return HeadlessJsTaskConfig("GuardianAnalyzeNotification", Arguments.fromBundle(extras), 15000, true)
  }
}
