package dev.rourunisen.tapauth.data

import android.content.SharedPreferences
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test

class KeypairRepositoryTest {

    private class InMemorySharedPreferences : SharedPreferences {
        val data = mutableMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = data.toMutableMap()

        override fun getString(key: String?, defValue: String?): String? =
            (data[key] as? String) ?: defValue

        override fun getStringSet(
            key: String?,
            defValues: MutableSet<String>?,
        ): MutableSet<String>? = defValues

        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue

        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float =
            (data[key] as? Float) ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            (data[key] as? Boolean) ?: defValue

        override fun contains(key: String?): Boolean = data.containsKey(key)

        override fun edit(): SharedPreferences.Editor =
            object : SharedPreferences.Editor {
                private val updates = mutableMapOf<String, Any?>()
                private val removals = mutableSetOf<String>()
                private var clearAll = false

                override fun putString(key: String?, value: String?): SharedPreferences.Editor =
                    apply {
                        if (key != null) updates[key] = value
                    }

                override fun putStringSet(
                    key: String?,
                    values: MutableSet<String>?,
                ): SharedPreferences.Editor = apply {
                    if (key != null) updates[key] = values
                }

                override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                    if (key != null) updates[key] = value
                }

                override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply {
                    if (key != null) updates[key] = value
                }

                override fun putFloat(key: String?, value: Float): SharedPreferences.Editor =
                    apply {
                        if (key != null) updates[key] = value
                    }

                override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor =
                    apply {
                        if (key != null) updates[key] = value
                    }

                override fun remove(key: String?): SharedPreferences.Editor = apply {
                    if (key != null) removals.add(key)
                }

                override fun clear(): SharedPreferences.Editor = apply { clearAll = true }

                override fun commit(): Boolean {
                    apply()
                    return true
                }

                override fun apply() {
                    if (clearAll) data.clear()
                    removals.forEach { data.remove(it) }
                    updates.forEach { (k, v) ->
                        if (v == null) data.remove(k) else data[k] = v
                    }
                }
            }

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
    }

    private class FakeKeyWrap : KeyWrap {
        var failDecrypt = false

        override fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
            val iv = byteArrayOf(1, 2, 3, 4)
            val ciphertext = plaintext.map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
            return ciphertext to iv
        }

        override fun decrypt(ciphertext: ByteArray, iv: ByteArray): ByteArray {
            if (failDecrypt) {
                throw IllegalStateException("Keystore temporarily locked")
            }
            return ciphertext.map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
        }

        override fun deleteKey() = Unit
    }

    private fun newRepo(
        prefs: InMemorySharedPreferences,
        keyWrap: KeyWrap,
        nextPair: () -> ServerKeypair,
    ): KeypairRepository =
        KeypairRepository(
            prefs = prefs,
            keyWrap = keyWrap,
            keypairGenerator = nextPair,
            encodeBase64 = { Base64.getEncoder().encodeToString(it) },
            decodeBase64 = { Base64.getDecoder().decode(it) },
        )

    @Test
    fun freshInstallGeneratesAndReloadsSameKeypair() {
        val prefs = InMemorySharedPreferences()
        val keyWrap = FakeKeyWrap()
        var generatedCount = 0
        val expected =
            ServerKeypair(privateKey = ByteArray(32) { 0x11 }, publicKey = ByteArray(32) { 0x22 })

        val repo1 =
            newRepo(prefs, keyWrap) {
                generatedCount++
                expected
            }
        val first = repo1.getKeypair()
        assertEquals(1, generatedCount)
        assertArrayEquals(expected.publicKey, first.publicKey)
        assertArrayEquals(expected.privateKey, first.privateKey)

        val repo2 =
            newRepo(prefs, keyWrap) {
                generatedCount++
                ServerKeypair(ByteArray(32) { 0x33 }, ByteArray(32) { 0x44 })
            }
        val reloaded = repo2.getKeypair()
        assertEquals(1, generatedCount)
        assertArrayEquals(expected.publicKey, reloaded.publicKey)
        assertArrayEquals(expected.privateKey, reloaded.privateKey)
    }

    @Test
    fun transientDecryptFailureThrowsWithoutWipingOrRegeneratingEdS() {
        val prefs = InMemorySharedPreferences()
        val keyWrap = FakeKeyWrap()
        var generatedCount = 0
        val original =
            ServerKeypair(
                privateKey = ByteArray(32) { 0xAA.toByte() },
                publicKey = ByteArray(32) { 0xBB.toByte() },
            )

        val initialRepo =
            newRepo(prefs, keyWrap) {
                generatedCount++
                original
            }
        initialRepo.getKeypair()
        assertEquals(1, generatedCount)

        keyWrap.failDecrypt = true
        val failingRepo =
            newRepo(prefs, keyWrap) {
                generatedCount++
                ServerKeypair(ByteArray(32) { 0xCC.toByte() }, ByteArray(32) { 0xDD.toByte() })
            }
        assertThrows(KeypairLoadException::class.java) { failingRepo.getKeypair() }
        assertEquals(1, generatedCount)
        assertNotNull(prefs.getString("public_key", null))
        assertNotNull(prefs.getString("private_key_encrypted", null))
        assertNotNull(prefs.getString("private_key_iv", null))

        keyWrap.failDecrypt = false
        val recoveredRepo =
            newRepo(prefs, keyWrap) {
                generatedCount++
                ServerKeypair(ByteArray(32) { 0xEE.toByte() }, ByteArray(32) { 0xFF.toByte() })
            }
        val recovered = recoveredRepo.getKeypair()
        assertEquals(1, generatedCount)
        assertArrayEquals(original.publicKey, recovered.publicKey)
        assertArrayEquals(original.privateKey, recovered.privateKey)
    }

    @Test
    fun incompleteStoredPrefsThrowsWithoutClearingPrefs() {
        val prefs = InMemorySharedPreferences()
        prefs
            .edit()
            .putString("public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 0x01 }))
            .apply()
        val keyWrap = FakeKeyWrap()
        var generatedCount = 0

        val repo =
            newRepo(prefs, keyWrap) {
                generatedCount++
                ServerKeypair(ByteArray(32) { 0x02 }, ByteArray(32) { 0x03 })
            }
        assertThrows(KeypairLoadException::class.java) { repo.getKeypair() }
        assertEquals(0, generatedCount)
        assertNotNull(prefs.getString("public_key", null))
    }

    @Test
    fun serverKeypairToStringRedactsPrivateKey() {
        val secretBytes = ByteArray(32) { (0xA0 + it).toByte() }
        val keypair = ServerKeypair(privateKey = secretBytes, publicKey = ByteArray(32) { 0x01 })
        val rendered = keypair.toString()

        assertEquals(true, rendered.contains("<redacted>"))
        assertEquals(true, rendered.contains("publicKeySize=32"))
        val hexPrefix = secretBytes.take(4).joinToString("") { "%02x".format(it) }
        assertEquals(false, rendered.contains(hexPrefix))
    }
}
