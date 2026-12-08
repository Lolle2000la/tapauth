package dev.rourunisen.tapauth.data

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import dev.rourunisen.tapauth.crypto.generateKeypair
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The phone's long-term Ed25519 identity keypair (`Ed_S`).
 *
 * A plain value holder for the pair this repository persists: [generateKeypair] is the FFI entry
 * point and returns the two keys positionally as `[privateKey, publicKey]`, which this type keeps
 * named so callers cannot swap them.
 */
data class ServerKeypair(val privateKey: ByteArray, val publicKey: ByteArray) {
    override fun toString(): String =
        "ServerKeypair(privateKey=<redacted>, publicKeySize=${publicKey.size})"
}

class KeypairLoadException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

internal interface KeyWrap {
    fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray>

    fun decrypt(ciphertext: ByteArray, iv: ByteArray): ByteArray

    fun deleteKey()
}

private class AndroidKeystoreKeyWrap : KeyWrap {
    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    }

    override fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
        val encryptionKey = getOrCreateEncryptionKey()
        val cipher = Cipher.getInstance(ENCRYPTION_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey)
        return cipher.doFinal(plaintext) to cipher.iv
    }

    override fun decrypt(ciphertext: ByteArray, iv: ByteArray): ByteArray {
        val encryptionKey = getOrCreateEncryptionKey()
        val cipher = Cipher.getInstance(ENCRYPTION_TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_LENGTH, iv)
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, spec)
        return cipher.doFinal(ciphertext)
    }

    override fun deleteKey() {
        if (keyStore.containsAlias(KEYSTORE_ALIAS)) {
            keyStore.deleteEntry(KEYSTORE_ALIAS)
        }
    }

    private fun getOrCreateEncryptionKey(): SecretKey {
        if (keyStore.containsAlias(KEYSTORE_ALIAS)) {
            return keyStore.getKey(KEYSTORE_ALIAS, null) as SecretKey
        }

        val keyGenerator =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)

        val keyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                    KEYSTORE_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(false)
                .build()

        keyGenerator.init(keyGenParameterSpec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "tapauth_keypair_encryption_key"
        private const val ENCRYPTION_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_LENGTH = 128
    }
}

/**
 * Manages the server's Ed25519 keypair for signing authentication grants. The keypair is generated
 * once and stored securely using Android Keystore.
 */
class KeypairRepository
internal constructor(
    private val prefs: SharedPreferences,
    private val keyWrap: KeyWrap,
    private val keypairGenerator: () -> ServerKeypair,
    private val encodeBase64: (ByteArray) -> String = { Base64.encodeToString(it, Base64.NO_WRAP) },
    private val decodeBase64: (String) -> ByteArray = { Base64.decode(it, Base64.NO_WRAP) },
) {

    constructor(
        context: Context,
    ) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        keyWrap = AndroidKeystoreKeyWrap(),
        keypairGenerator = {
            val generated = generateKeypair()
            ServerKeypair(privateKey = generated.first(), publicKey = generated.last())
        },
    )

    private val hmacKeyStore: KeyStore by lazy {
        KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    }

    private var cachedKeypair: ServerKeypair? = null

    /** Get the server keypair, generating it if it doesn't exist */
    fun getKeypair(): ServerKeypair {
        // Check cache first
        cachedKeypair?.let {
            return it
        }

        // Try to load from storage
        val stored = loadKeypair()
        if (stored != null) {
            cachedKeypair = stored
            return stored
        }

        // Generate new keypair
        Log.i(TAG, "Generating new server Ed25519 keypair")
        val keypair = keypairGenerator()
        storeKeypair(keypair)
        cachedKeypair = keypair

        return keypair
    }

    /** Get the server's public key */
    fun getPublicKey(): ByteArray {
        return getKeypair().publicKey
    }

    /** Get the server's private key (for signing) */
    fun getPrivateKey(): ByteArray {
        return getKeypair().privateKey
    }

    /** Check if a keypair exists */
    fun hasKeypair(): Boolean {
        return prefs.contains(KEY_PRIVATE_KEY_ENCRYPTED) && prefs.contains(KEY_PUBLIC_KEY)
    }

    /** Delete the stored keypair (for testing or reset) */
    fun deleteKeypair() {
        Log.w(TAG, "Deleting server keypair")
        prefs
            .edit()
            .remove(KEY_PRIVATE_KEY_ENCRYPTED)
            .remove(KEY_PUBLIC_KEY)
            .remove(KEY_PRIVATE_KEY_IV)
            .apply()
        cachedKeypair = null

        // Remove encryption key from keystore
        keyWrap.deleteKey()
    }

    private fun storeKeypair(keypair: ServerKeypair) {
        // Store public key directly (not sensitive)
        val publicKeyB64 = encodeBase64(keypair.publicKey)

        // Encrypt private key with Android Keystore
        val (encryptedPrivateKey, iv) = keyWrap.encrypt(keypair.privateKey)

        val encryptedPrivateKeyB64 = encodeBase64(encryptedPrivateKey)
        val ivB64 = encodeBase64(iv)

        prefs
            .edit()
            .putString(KEY_PUBLIC_KEY, publicKeyB64)
            .putString(KEY_PRIVATE_KEY_ENCRYPTED, encryptedPrivateKeyB64)
            .putString(KEY_PRIVATE_KEY_IV, ivB64)
            .apply()

        Log.d(TAG, "Stored server keypair (public key: ${keypair.publicKey.size} bytes)")
    }

    private fun loadKeypair(): ServerKeypair? {
        val publicKeyB64 = prefs.getString(KEY_PUBLIC_KEY, null)
        val encryptedPrivateKeyB64 = prefs.getString(KEY_PRIVATE_KEY_ENCRYPTED, null)
        val ivB64 = prefs.getString(KEY_PRIVATE_KEY_IV, null)

        // Only a genuinely absent identity (fresh install / reset) returns null so
        // getKeypair() may generate Ed_S. Any persisted state that fails to
        // decode or decrypt must fail closed without wiping or regenerating Ed_S.
        if (publicKeyB64 == null && encryptedPrivateKeyB64 == null && ivB64 == null) {
            return null
        }
        if (publicKeyB64 == null || encryptedPrivateKeyB64 == null || ivB64 == null) {
            throw KeypairLoadException(
                "Stored server keypair is incomplete; refusing to regenerate identity",
            )
        }

        try {
            val publicKey = decodeBase64(publicKeyB64)
            val encryptedPrivateKey = decodeBase64(encryptedPrivateKeyB64)
            val iv = decodeBase64(ivB64)

            val privateKey = keyWrap.decrypt(encryptedPrivateKey, iv)

            Log.d(TAG, "Loaded server keypair from storage")
            return ServerKeypair(privateKey, publicKey)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load keypair from storage", e)
            throw KeypairLoadException("Failed to decrypt stored server keypair", e)
        }
    }

    /** Get or create a symmetric HMAC key stored in Android Keystore for use with HmacSHA256. */
    fun getOrCreateHmacKey(): SecretKey {
        // If key already exists in keystore, return it
        if (hmacKeyStore.containsAlias(KEYSTORE_HMAC_ALIAS)) {
            return hmacKeyStore.getKey(KEYSTORE_HMAC_ALIAS, null) as SecretKey
        }

        // Generate new HMAC key in Android Keystore
        val keyGenerator =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE_PROVIDER)

        val keyGenParameterSpec =
            KeyGenParameterSpec.Builder(KEYSTORE_HMAC_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .build()

        keyGenerator.init(keyGenParameterSpec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val TAG = "KeypairRepository"
        private const val PREFS_NAME = "tapauth_server_keypair"
        private const val KEY_PUBLIC_KEY = "public_key"
        private const val KEY_PRIVATE_KEY_ENCRYPTED = "private_key_encrypted"
        private const val KEY_PRIVATE_KEY_IV = "private_key_iv"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "tapauth_keypair_encryption_key"
        private const val KEYSTORE_HMAC_ALIAS = "tapauth_hmac_key"
        private const val ENCRYPTION_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_LENGTH = 128
    }
}
