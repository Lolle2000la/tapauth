package dev.rourunisen.tapauth

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.ActivityCompat

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            Log.d("BootReceiver", "Device boot completed")

            // Check for POST_NOTIFICATIONS permission on Android 13+
            val hasNotificationPermission =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    ActivityCompat.checkSelfPermission(
                        context,
                        android.Manifest.permission.POST_NOTIFICATIONS,
                    ) == PackageManager.PERMISSION_GRANTED
                } else {
                    // Not required on older versions
                    true
                }

            if (!hasNotificationPermission) {
                Log.w(
                    "BootReceiver",
                    "Skipping service start - POST_NOTIFICATIONS permission not granted",
                )
                return
            }

            Log.d("BootReceiver", "Syncing TapAuth background services")
            try {
                dev.rourunisen.tapauth.service.BackgroundServices.sync(context)
            } catch (e: Exception) {
                Log.w("BootReceiver", "Failed to start services on boot: ${e.message}")
            }
        }
    }
}
