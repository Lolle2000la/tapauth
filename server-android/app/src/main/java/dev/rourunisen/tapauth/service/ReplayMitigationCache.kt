package dev.rourunisen.tapauth.service

import android.util.Log
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs

/**
 * Cache for mitigating replay attacks according to authentication-flow.md Section 2.2.
 *
 * Implements two defenses:
 * 1. Nonce Check (Primary): Maintains cache of all received challenge nonces
 * 2. Timestamp Check (Secondary): Validates 60-second validity window
 */
class ReplayMitigationCache(
    // Injectable wall-clock in Unix seconds. Defaults to the system clock; the
    // unit tests override it so the 60-second window boundary is deterministic
    // (a real clock can tick between building a timestamp and isReplay reading
    // "now", which made the +61s case flaky).
    private val nowSecondsProvider: () -> Long = { System.currentTimeMillis() / 1000 },
) {

    private val challengeCache = ConcurrentHashMap<String, Long>()

    companion object {
        private const val TAG = "ReplayMitigationCache"
        private const val TIMESTAMP_VALIDITY_SECONDS = 60L // 60-second validity window per spec
        private const val CACHE_EXPIRY_SECONDS = 120L // 120-second session timeout per spec

        @Volatile private var instance: ReplayMitigationCache? = null

        fun getInstance(): ReplayMitigationCache {
            return instance
                ?: synchronized(this) { instance ?: ReplayMitigationCache().also { instance = it } }
        }
    }

    /**
     * Check if a request is a replay attack.
     *
     * @param challenge The challenge nonce from the authentication request
     * @param timestampUnixSeconds The timestamp from the authentication request
     * @return true if the request is a replay (should be rejected), false otherwise
     */
    fun isReplay(challenge: ByteArray, timestampUnixSeconds: Long): Boolean {
        val challengeHex = challenge.toHex()
        val nowSeconds = nowSecondsProvider()

        // Defense 1: Timestamp Check (Secondary Defense)
        // Reject if timestamp is outside the 60-second validity window
        val timestampDelta = abs(nowSeconds - timestampUnixSeconds)
        if (timestampDelta > TIMESTAMP_VALIDITY_SECONDS) {
            Log.w(
                TAG,
                "Replay detected: Stale timestamp (delta=${timestampDelta}s, threshold=${TIMESTAMP_VALIDITY_SECONDS}s)",
            )
            return true
        }

        // Defense 2: Nonce Check (Primary Defense)
        // Atomically check and insert under ConcurrentHashMap's per-key lock so two
        // concurrent datagrams for the same challenge (e.g. IPv4/IPv6 multicast or a
        // retransmit arriving on the same transport) can never both pass.
        val expiryTime = nowSeconds + CACHE_EXPIRY_SECONDS
        var alreadySeen = false
        challengeCache.compute(challengeHex) { _, existingExpiry ->
            if (existingExpiry != null && existingExpiry >= nowSeconds) {
                alreadySeen = true
                existingExpiry
            } else {
                alreadySeen = false
                expiryTime
            }
        }
        if (alreadySeen) {
            Log.w(
                TAG,
                "Replay detected: Challenge nonce already seen (challenge=${challengeHex.take(16)}...)",
            )
            return true
        }

        // Clean expired entries periodically
        cleanExpired(nowSeconds)

        Log.d(
            TAG,
            "Challenge accepted (cache size=${challengeCache.size}, challenge=${challengeHex.take(16)}...)",
        )
        return false
    }

    /** Remove expired entries from the cache. Called periodically during isReplay() checks. */
    private fun cleanExpired(nowSeconds: Long) {
        val sizeBefore = challengeCache.size

        challengeCache.entries.removeIf { (_, expiryTime) -> expiryTime < nowSeconds }

        val sizeAfter = challengeCache.size
        if (sizeBefore != sizeAfter) {
            Log.d(
                TAG,
                "Cleaned ${sizeBefore - sizeAfter} expired entries from cache (remaining=${sizeAfter})",
            )
        }
    }

    /** Clear all cached challenges. Useful for testing or manual cache reset. */
    fun clear() {
        challengeCache.clear()
        Log.d(TAG, "Cache cleared")
    }
}

/** Extension function to convert ByteArray to hex string */
private fun ByteArray.toHex(): String {
    return joinToString("") { "%02x".format(it) }
}
