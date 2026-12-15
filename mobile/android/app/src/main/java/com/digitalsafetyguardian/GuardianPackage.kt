package com.digitalsafetyguardian

/**
 * GuardianPackage.kt
 * -----------------------------------------------------------------------------
 * Registers GuardianModule with React Native (added in MainApplication.kt).
 * -----------------------------------------------------------------------------
 */

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager

class GuardianPackage : ReactPackage {
  @Deprecated("Required by the ReactPackage interface")
  override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
    listOf(GuardianModule(reactContext))

  override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> = emptyList()
}
