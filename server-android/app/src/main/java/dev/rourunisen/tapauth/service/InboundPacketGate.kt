package dev.rourunisen.tapauth.service

import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong

/**
 * Synchronous pre-authentication gate and concurrency limiter for inbound UDP frames.
 *
 * Runs the lightweight length check, temporal-ID extraction, and cache lookup inline on the
 * receiving thread so unrecognized or malformed packets never spawn a coroutine. Matching packets
 * acquire one permit from a bounded semaphore before launching asynchronous decryption/handling.
 */
internal class InboundPacketGate(
    maxInFlight: Int = DEFAULT_MAX_IN_FLIGHT,
    private val dropLogWindowMs: Long = DEFAULT_DROP_LOG_WINDOW_MS,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val onDropLog: (String) -> Unit,
    private val extractTemporalId: (ByteArray) -> ByteArray?,
    private val lookupTemporalId: (ByteArray) -> String?,
    private val launchWork: (suspend () -> Unit) -> Unit,
) {
    private val semaphore = Semaphore(maxInFlight)
    private val invalidDropLogGate = DropLogGate(dropLogWindowMs, nowMs)
    private val busyDropLogGate = DropLogGate(dropLogWindowMs, nowMs)

    init {
        require(maxInFlight > 0) { "maxInFlight must be positive" }
        require(dropLogWindowMs >= 0) { "dropLogWindowMs must be non-negative" }
    }

    fun submit(data: ByteArray, work: suspend (deviceId: String) -> Unit): Boolean {
        if (data.size < MIN_PACKET_BYTES) {
            if (invalidDropLogGate.shouldLog()) {
                onDropLog("Dropping undersized inbound packet (${data.size} bytes)")
            }
            return false
        }

        val temporalId =
            try {
                extractTemporalId(data)
            } catch (_: Exception) {
                null
            }
        if (temporalId == null) {
            if (invalidDropLogGate.shouldLog()) {
                onDropLog("Failed to extract temporal ID from inbound packet, dropping")
            }
            return false
        }

        val deviceId =
            try {
                lookupTemporalId(temporalId)
            } catch (_: Exception) {
                null
            }
        if (deviceId == null) {
            if (invalidDropLogGate.shouldLog()) {
                onDropLog("Invalid temporal ID, silently dropping packet (DoS mitigation)")
            }
            return false
        }

        if (!semaphore.tryAcquire()) {
            if (busyDropLogGate.shouldLog()) {
                onDropLog("Too many in-flight inbound requests, dropping packet")
            }
            return false
        }

        try {
            launchWork {
                try {
                    work(deviceId)
                } finally {
                    semaphore.release()
                }
            }
        } catch (t: Throwable) {
            semaphore.release()
            throw t
        }
        return true
    }

    companion object {
        const val DEFAULT_MAX_IN_FLIGHT = 16
        const val DEFAULT_DROP_LOG_WINDOW_MS = 60_000L
        const val MIN_PACKET_BYTES = 16
    }
}

internal class DropLogGate(
    private val windowMs: Long,
    private val nowMs: () -> Long,
) {
    private val lastLoggedAtMs = AtomicLong(Long.MIN_VALUE / 2)

    fun shouldLog(): Boolean {
        val now = nowMs()
        while (true) {
            val prev = lastLoggedAtMs.get()
            if (now - prev < windowMs) {
                return false
            }
            if (lastLoggedAtMs.compareAndSet(prev, now)) {
                return true
            }
        }
    }
}
