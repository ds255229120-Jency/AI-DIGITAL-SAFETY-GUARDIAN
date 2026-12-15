package com.digitalsafetyguardian

/**
 * QuickScan.kt
 * -----------------------------------------------------------------------------
 * Native safety net. Normally every notification is analysed by the full
 * JavaScript engine (NLP + ML + URL model + fusion) through a Headless JS task.
 * On some phones Android refuses to start that background task (battery
 * optimisation / background-start limits). In that case this tiny keyword
 * check still raises an immediate warning, and the notification is queued so
 * the full engine analyses it the next time the app opens.
 * -----------------------------------------------------------------------------
 */

object QuickScan {
  private val STRONG = listOf(
    Regex("\\b(share|send|tell)\\b.{0,30}\\b(otp|pin|cvv|password)\\b", RegexOption.IGNORE_CASE),
    Regex("\\b(kyc|pan|aadhaar)\\b.{0,40}\\b(update|expire|block|suspend)", RegexOption.IGNORE_CASE),
    Regex("\\b(account|card|sim|upi)\\b.{0,40}\\b(blocked|suspended|deactivated|locked)\\b", RegexOption.IGNORE_CASE),
    Regex("\\b(anydesk|teamviewer|\\.apk)\\b", RegexOption.IGNORE_CASE),
    Regex("\\b(digital arrest|arrest warrant|customs (duty|fee))\\b", RegexOption.IGNORE_CASE),
    Regex("\\b(lottery|you have won|claim your (prize|reward))\\b", RegexOption.IGNORE_CASE),
  )
  private val LINK = Regex("(https?://|www\\.|bit\\.ly|tinyurl)", RegexOption.IGNORE_CASE)

  /** isSuspicious – true when a strong scam phrase appears (optionally with a link). */
  fun isSuspicious(text: String): Boolean {
    val hits = STRONG.count { it.containsMatchIn(text) }
    return hits >= 2 || (hits >= 1 && LINK.containsMatchIn(text))
  }
}
