package dev.rourunisen.tapauth.service

import android.util.Log
import dev.rourunisen.tapauth.crypto.currentTimeWindow
import dev.rourunisen.tapauth.crypto.generateTemporalIdentifier
import dev.rourunisen.tapauth.data.DeviceRepository
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/**
 * Pre-authentication DoS mitigation via temporal identifier caching.
 *
 * Per specification:
 * - Pre-calculate valid temporal_identifiers for all paired clients
 * - Cache `{currentWindow - 1, currentWindow, currentWindow + 1}` (60s windows), tolerating up to
 *   60s of clock skew in either direction across a window boundary
 * - Check incoming packets against cache before attempting decryption
 * - Silently drop packets with invalid temporal IDs (including `currentWindow - 2` and
 *   `currentWindow + 2`)
 *
 * The precomputed ID set is refreshed when the 60s window rolls over (checked lazily on the first
 * packet of a new window, so a Doze-frozen coroutine loop can never leave it stale) and immediately
 * whenever the paired-device list changes.
 *
 * The window is [currentTimeWindow], not `System.currentTimeMillis()`: the identifiers are derived
 * in Rust from `unix_seconds / 60`, and computing that split in two languages would let a rounding
 * difference between them silently invalidate every identifier in the cache.
 */
class TemporalIdCache
internal constructor(
    private val scope: CoroutineScope,
    private val loadDevicesSync: () -> List<CachedDevice>,
    private val loadDevicesSuspend: suspend () -> List<CachedDevice>,
    private val currentWindow: () -> Long = { currentTimeWindow() },
    private val deriveTemporalId: (ByteArray, Long, Int) -> ByteArray = { csk, window, alg ->
        generateTemporalIdentifier(csk, window, alg)
    },
    private val registerDevicesChangedListener: (() -> Unit) -> Unit = {
        DeviceRepository.addOnDevicesChangedListener(it)
    },
    private val unregisterDevicesChangedListener: (() -> Unit) -> Unit = {
        DeviceRepository.removeOnDevicesChangedListener(it)
    },
) {

    constructor(
        deviceRepository: DeviceRepository,
        scope: CoroutineScope,
    ) : this(
        scope = scope,
        loadDevicesSync = {
            deviceRepository.getAllPairedDevicesSync().map {
                CachedDevice(it.deviceId, it.csk, it.hashAlgorithm)
            }
        },
        loadDevicesSuspend = {
            deviceRepository.getAllPairedDevices().map {
                CachedDevice(it.deviceId, it.csk, it.hashAlgorithm)
            }
        },
    )

    private val generation = AtomicLong(0)
    @Volatile private var stopped = false

    // Maps temporal_id (hex string) -> client device ID
    @Volatile private var validIds = ConcurrentHashMap<String, String>()

    @Volatile private var cachedDevices: List<CachedDevice> = emptyList()
    @Volatile private var lastComputedWindow: Long = -1

    /**
     * Whether the paired-device list has been successfully read at least once.
     *
     * Distinguishes "not loaded yet" (retry the disk read when a packet arrives) from "loaded and
     * genuinely empty" (trust the [DeviceRepository] change listener for additions and never touch
     * disk on the packet path — otherwise every packet against a device with zero paired devices
     * would trigger a SharedPreferences read + JSON parse).
     */
    @Volatile private var devicesLoaded = false

    /**
     * One paired device, reduced to what the temporal-identifier computation needs.
     *
     * [csk] is the key itself, so [toString] is hand-written and redacts it: the compiler's derived
     * form would print the bytes through `java.util.Arrays.toString` as `csk=[12, 255, …]`. Nothing
     * logs this class today, and the override is what keeps a future log line from being the leak.
     * `internal` rather than `private` so a JVM unit test can pin that rendering.
     */
    internal data class CachedDevice(
        val deviceId: String,
        val csk: ByteArray,
        val hashAlgorithm: Int,
    ) {
        override fun toString(): String =
            "CachedDevice(deviceId=$deviceId, csk=<redacted>, hashAlgorithm=$hashAlgorithm)"
    }

    /**
     * Stable instance, so [stop] can unregister exactly this observer: the device-change registry
     * holds one listener per transport and cannot be cleared wholesale from here.
     */
    private val devicesChangedListener: () -> Unit = { scope.launch { refreshDeviceList() } }

    fun start() {
        stop()
        stopped = false
        registerDevicesChangedListener(devicesChangedListener)
        scope.launch { refreshDeviceList() }
        Log.d(TAG, "Started temporal ID cache")
    }

    fun stop() {
        stopped = true
        generation.incrementAndGet()
        unregisterDevicesChangedListener(devicesChangedListener)
        synchronized(this) {
            validIds.clear()
            cachedDevices = emptyList()
            lastComputedWindow = -1
            devicesLoaded = false
        }
        Log.d(TAG, "Stopped temporal ID cache")
    }

    /**
     * Check if the given temporal identifier is valid.
     *
     * Uses in-memory O(1) cache lookup across precomputed current and previous time windows for all
     * paired devices, providing instantaneous verification without disk I/O or JNI overhead.
     *
     * @param temporalId The 16-byte temporal identifier from the packet
     * @return Pair of (isValid, deviceId) - deviceId is null if invalid
     */
    fun isValidTemporalId(temporalId: ByteArray): Pair<Boolean, String?> {
        if (temporalId.size != 16) {
            Log.w(TAG, "Invalid temporal ID length: ${temporalId.size}")
            return Pair(false, null)
        }

        if (stopped) {
            return Pair(false, null)
        }

        val idHex = temporalId.toHex()
        ensureCacheIsCurrent()

        val deviceId = validIds[idHex]
        return if (deviceId != null) {
            Pair(true, deviceId)
        } else {
            Pair(false, null)
        }
    }

    private fun ensureCacheIsCurrent() {
        if (stopped) return
        val window = currentWindow()

        if (window != lastComputedWindow || !devicesLoaded) {
            synchronized(this) {
                if (stopped) return
                if (window != lastComputedWindow || !devicesLoaded) {
                    recomputeCache(window)
                }
            }
        }
    }

    private fun recomputeCache(window: Long) {
        if (stopped) return
        var devices = cachedDevices
        if (!devicesLoaded) {
            // Lazy-path reload: the first packet can arrive before start()'s initial
            // refreshDeviceList() completes, so load the paired devices here as well. Only a
            // successful load (or a refreshDeviceList() call) sets devicesLoaded; a load failure
            // returns early without advancing lastComputedWindow so the next packet retries.
            devices =
                try {
                    loadDevicesSync()
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to load paired devices for temporal ID cache", e)
                    return
                }
            cachedDevices = devices
            devicesLoaded = true
        }

        validIds = computeValidIds(devices, window)
        lastComputedWindow = window
        Log.d(
            TAG,
            "Recomputed cache on-demand: ${validIds.size} valid IDs for ${devices.size} devices",
        )
    }

    suspend fun refreshDeviceList() {
        val gen = generation.incrementAndGet()
        try {
            val mapped = loadDevicesSuspend()
            synchronized(this) {
                if (gen != generation.get()) {
                    return
                }
                cachedDevices = mapped
                devicesLoaded = true
                val window = currentWindow()
                validIds = computeValidIds(mapped, window)
                lastComputedWindow = window
            }
            Log.d(TAG, "Refreshed device list: ${mapped.size} paired devices")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to refresh device list", e)
        }
    }

    /** Compute the valid temporal ID set for [devices] across `{W - 1, W, W + 1}`. */
    private fun computeValidIds(
        devices: List<CachedDevice>,
        currentWindow: Long,
    ): ConcurrentHashMap<String, String> {
        val newIds = ConcurrentHashMap<String, String>()

        for (device in devices) {
            try {
                if (currentWindow > 0L) {
                    newIds[temporalIdHex(device, currentWindow - 1)] = device.deviceId
                }
                newIds[temporalIdHex(device, currentWindow)] = device.deviceId
                newIds[temporalIdHex(device, currentWindow + 1)] = device.deviceId
            } catch (e: Exception) {
                Log.w(TAG, "Failed to generate temporal IDs for device ${device.deviceId}", e)
            }
        }

        return newIds
    }

    /**
     * Hash one 60s window with the hash algorithm this pairing negotiated, so an id derived under a
     * different hash can never match this device's entries.
     *
     * The negotiated id is passed straight into Rust (`generateTemporalIdentifier`) rather than
     * hard-coding SHA-256: `SHA256` is the only algorithm this build implements, so an id it cannot
     * derive (a tampered or unknown stored value) is rejected there instead of being answered with
     * a SHA-256 id.
     *
     * `window` is the 60-second window (`unix_seconds / 60`), which is what the Rust derivation
     * expects — not a unix timestamp.
     */
    private fun temporalIdHex(device: CachedDevice, window: Long): String {
        return deriveTemporalId(device.csk, window, device.hashAlgorithm).toHex()
    }

    private fun ByteArray.toHex(): String {
        return joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val TAG = "TemporalIdCache"
    }
}
