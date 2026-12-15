package com.digitalsafetyguardian

import android.content.Intent
import com.facebook.react.ReactActivity
import com.facebook.react.ReactActivityDelegate
import com.facebook.react.defaults.DefaultReactActivityDelegate

/**
 * MainActivity.kt – hosts the React Native UI.
 */
class MainActivity : ReactActivity() {

  /** Name of the JS component registered in index.js (matches app.json "name"). */
  override fun getMainComponentName(): String = "DigitalSafetyGuardian"

  override fun createReactActivityDelegate(): ReactActivityDelegate =
      DefaultReactActivityDelegate(this, mainComponentName)

  /**
   * When the user taps a security alert while the app is already open,
   * keep the new Intent so JS can read the "openTab" extra (GuardianModule.getLaunchTab).
   */
  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
  }
}
