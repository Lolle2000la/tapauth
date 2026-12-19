package dev.rourunisen.tapauth.service

import java.nio.ByteBuffer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class TemporalIdCacheTest {

    private fun fakeId(seed: Byte, window: Long): ByteArray =
        ByteBuffer.allocate(16).put(seed).putLong(window).array()

    @Test
    fun acceptsWindowToleranceAndRefusesTwoBackAndTwoAhead() {
        var window = 1_000L
        val scope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
        val device = TemporalIdCache.CachedDevice("dev-1", byteArrayOf(1, 2, 3), 1)
        try {
            val cache =
                TemporalIdCache(
                    scope = scope,
                    loadDevicesSync = { listOf(device) },
                    loadDevicesSuspend = { listOf(device) },
                    currentWindow = { window },
                    deriveTemporalId = { csk, w, _ -> fakeId(csk[0], w) },
                    registerDevicesChangedListener = {},
                    unregisterDevicesChangedListener = {},
                )

            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 1_000L)))
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 999L)))
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 1_001L)))

            val twoBack = cache.isValidTemporalId(fakeId(1, 998L))
            assertFalse(twoBack.first)
            assertNull(twoBack.second)

            val twoAhead = cache.isValidTemporalId(fakeId(1, 1_002L))
            assertFalse(twoAhead.first)
            assertNull(twoAhead.second)

            // Advancing across the 60s boundary accepts W+1 and W, and refuses W-1.
            window = 1_001L
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 1_002L)))
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 1_001L)))
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 1_000L)))
            assertFalse(cache.isValidTemporalId(fakeId(1, 999L)).first)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun staleRefreshGenerationDoesNotOverwriteNewerDeviceListOrStop() = runBlocking {
        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val firstStarted = CompletableDeferred<Unit>()
        val releaseFirst = CompletableDeferred<Unit>()
        var loadCalls = 0

        val oldDevice = TemporalIdCache.CachedDevice("old-dev", byteArrayOf(1), 1)
        val newDevice = TemporalIdCache.CachedDevice("new-dev", byteArrayOf(2), 1)
        var syncDevices: List<TemporalIdCache.CachedDevice> = emptyList()

        try {
            val cache =
                TemporalIdCache(
                    scope = scope,
                    loadDevicesSync = { syncDevices },
                    loadDevicesSuspend = {
                        loadCalls += 1
                        if (loadCalls == 1) {
                            firstStarted.complete(Unit)
                            releaseFirst.await()
                            listOf(oldDevice)
                        } else {
                            listOf(newDevice)
                        }
                    },
                    currentWindow = { 500L },
                    deriveTemporalId = { csk, w, _ -> fakeId(csk[0], w) },
                    registerDevicesChangedListener = {},
                    unregisterDevicesChangedListener = {},
                )

            val firstRefresh = async { cache.refreshDeviceList() }
            firstStarted.await()

            // A newer refresh completes while the first is still suspended.
            cache.refreshDeviceList()
            assertEquals(Pair(true, "new-dev"), cache.isValidTemporalId(fakeId(2, 500L)))

            // Releasing the stale first refresh must not overwrite `new-dev` with `old-dev`.
            releaseFirst.complete(Unit)
            firstRefresh.await()

            assertEquals(Pair(true, "new-dev"), cache.isValidTemporalId(fakeId(2, 500L)))
            assertFalse(cache.isValidTemporalId(fakeId(1, 500L)).first)

            // Even when sync loader still has a live device, stop() must stay durable.
            syncDevices = listOf(newDevice)
            cache.stop()
            assertFalse(cache.isValidTemporalId(fakeId(2, 500L)).first)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun syncLoadFailureRetriesOnSubsequentPacketAndSucceeds() {
        val scope = CoroutineScope(Dispatchers.Unconfined + SupervisorJob())
        val device = TemporalIdCache.CachedDevice("dev-1", byteArrayOf(1, 2, 3), 1)
        var attempts = 0
        try {
            val cache =
                TemporalIdCache(
                    scope = scope,
                    loadDevicesSync = {
                        attempts += 1
                        if (attempts == 1) {
                            throw IllegalStateException("corrupt prefs")
                        }
                        listOf(device)
                    },
                    loadDevicesSuspend = { listOf(device) },
                    currentWindow = { 100L },
                    deriveTemporalId = { csk, w, _ -> fakeId(csk[0], w) },
                    registerDevicesChangedListener = {},
                    unregisterDevicesChangedListener = {},
                )

            // First call catches the exception and drops cleanly without advancing window.
            assertFalse(cache.isValidTemporalId(fakeId(1, 100L)).first)
            // Next packet retries the sync load and succeeds.
            assertEquals(Pair(true, "dev-1"), cache.isValidTemporalId(fakeId(1, 100L)))
        } finally {
            scope.cancel()
        }
    }
}
