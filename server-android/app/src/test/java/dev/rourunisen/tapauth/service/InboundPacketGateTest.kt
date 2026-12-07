package dev.rourunisen.tapauth.service

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InboundPacketGateTest {

    @Test
    fun nonMatchingFramesLaunchZeroCoroutinesAndRateLimitLogs() {
        var now = 1_000L
        val logs = mutableListOf<String>()
        val launches = AtomicInteger(0)
        val extractCalls = AtomicInteger(0)

        val gate =
            InboundPacketGate(
                maxInFlight = 4,
                dropLogWindowMs = 60_000L,
                nowMs = { now },
                onDropLog = { logs.add(it) },
                extractTemporalId = { data ->
                    extractCalls.incrementAndGet()
                    data.copyOf(16)
                },
                lookupTemporalId = { null },
                launchWork = { launches.incrementAndGet() },
            )

        // Short frames must not even invoke JNI extraction.
        repeat(50) { assertFalse(gate.submit(ByteArray(8)) {}) }
        assertEquals(0, extractCalls.get())
        assertEquals(0, launches.get())
        assertEquals(1, logs.size)

        // Non-matching temporal IDs within the same window launch zero coroutines and emit no extra
        // log.
        repeat(150) { assertFalse(gate.submit(ByteArray(32)) {}) }
        assertEquals(150, extractCalls.get())
        assertEquals(0, launches.get())
        assertEquals(1, logs.size)

        // Advancing past the window allows one more drop log.
        now += 60_000L
        assertFalse(gate.submit(ByteArray(32)) {})
        assertEquals(0, launches.get())
        assertEquals(2, logs.size)
    }

    @Test
    fun matchingFramesAreBoundedByMaxInFlightAndReleasePermits() = runBlocking {
        var now = 1_000L
        val logs = mutableListOf<String>()
        val launches = AtomicInteger(0)
        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val release = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val startedCount = AtomicInteger(0)

        try {
            val gate =
                InboundPacketGate(
                    maxInFlight = 2,
                    dropLogWindowMs = 60_000L,
                    nowMs = { now },
                    onDropLog = { logs.add(it) },
                    extractTemporalId = { it.copyOf(16) },
                    lookupTemporalId = { "device-1" },
                    launchWork = { block ->
                        launches.incrementAndGet()
                        scope.launch { block() }
                    },
                )

            repeat(2) {
                assertTrue(
                    gate.submit(ByteArray(32)) {
                        if (startedCount.incrementAndGet() == 2) {
                            started.complete(Unit)
                        }
                        release.await()
                    },
                )
            }
            started.await()

            // Excess matching frames while at capacity are dropped without launching coroutines.
            repeat(5) { assertFalse(gate.submit(ByteArray(32)) {}) }
            assertEquals(2, launches.get())
            assertEquals(1, logs.size)

            // Release in-flight work and ensure permits are freed for subsequent frames.
            release.complete(Unit)
            val completedAfterRelease = CompletableDeferred<Unit>()
            // Spin-wait briefly for the finally block to release the semaphore.
            var accepted = false
            for (attempt in 0 until 100) {
                if (
                    gate.submit(ByteArray(32)) {
                        completedAfterRelease.complete(Unit)
                    }
                ) {
                    accepted = true
                    break
                }
                Thread.sleep(5)
            }
            assertTrue("Permit should be released after in-flight work finishes", accepted)
            completedAfterRelease.await()
            assertEquals(3, launches.get())
        } finally {
            scope.cancel()
        }
    }
}
