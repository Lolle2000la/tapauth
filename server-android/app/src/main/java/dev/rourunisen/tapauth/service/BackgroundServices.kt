package dev.rourunisen.tapauth.service

import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import dev.rourunisen.tapauth.ble.BleGattService
import dev.rourunisen.tapauth.data.AppConfiguration

/**
 * Single policy for starting/stopping TapAuth's background transport services according to the
 * user's persisted [AppConfiguration] toggles.
 */
internal object BackgroundServices {
    private const val TAG = "BackgroundServices"

    fun sync(context: Context) {
        val config = AppConfiguration.getInstance(context)
        sync(
            udpEnabled = config.udpEnabled,
            bleEnabled = config.bleEnabled,
            startUdp = { AuthenticationService.start(context) },
            stopUdp = { AuthenticationService.stop(context) },
            startBle = {
                val bleIntent = Intent(context, BleGattService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(bleIntent)
                } else {
                    context.startService(bleIntent)
                }
            },
            stopBle = {
                context.stopService(Intent(context, BleGattService::class.java))
            },
        )
    }

    internal fun sync(
        udpEnabled: Boolean,
        bleEnabled: Boolean,
        startUdp: () -> Unit,
        stopUdp: () -> Unit,
        startBle: () -> Unit,
        stopBle: () -> Unit,
    ) {
        if (udpEnabled) {
            Log.d(TAG, "UDP transport enabled; starting AuthenticationService")
            startUdp()
        } else {
            Log.d(TAG, "UDP transport disabled; ensuring AuthenticationService is stopped")
            stopUdp()
        }

        if (bleEnabled) {
            Log.d(TAG, "BLE transport enabled; starting BleGattService")
            startBle()
        } else {
            Log.d(TAG, "BLE transport disabled; ensuring BleGattService is stopped")
            stopBle()
        }
    }
}
