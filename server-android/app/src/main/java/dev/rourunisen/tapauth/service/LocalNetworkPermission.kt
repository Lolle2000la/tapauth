package dev.rourunisen.tapauth.service

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * Android 17 (API 37) requires the runtime `ACCESS_LOCAL_NETWORK` permission for apps targeting API
 * 37+ to send or receive LAN/multicast traffic.
 */
internal object LocalNetworkPermission {
    const val REQUIRED_API_LEVEL: Int = 37

    fun isRequired(sdkInt: Int = Build.VERSION.SDK_INT): Boolean = sdkInt >= REQUIRED_API_LEVEL

    fun isGranted(context: Context, sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        if (!isRequired(sdkInt)) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_LOCAL_NETWORK,
        ) == PackageManager.PERMISSION_GRANTED
    }
}
