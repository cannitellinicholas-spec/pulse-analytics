package works.usual.pulse

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecureStore(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun getToken(): String? {
        return try {
            val ciphertext = prefs.getString(KEY_TOKEN_CIPHER, null)
            val iv = prefs.getString(KEY_TOKEN_IV, null)
            if (ciphertext.isNullOrBlank() || iv.isNullOrBlank()) return null
            decrypt(ciphertext, iv, getOrCreateKey())
        } catch (_: Exception) {
            clearStoredToken()
            null
        }
    }

    fun setToken(token: String?): Boolean {
        if (token.isNullOrBlank()) {
            clearStoredToken()
            return true
        }
        return try {
            val (ciphertext, iv) = encrypt(token, getOrCreateKey())
            prefs.edit()
                .putString(KEY_TOKEN_CIPHER, ciphertext)
                .putString(KEY_TOKEN_IV, iv)
                .commit()
        } catch (_: Exception) {
            clearStoredToken()
            false
        }
    }

    fun getServerUrl(): String? = prefs.getString(KEY_SERVER_URL, null)

    fun setServerUrl(value: String?) {
        prefs.edit().apply {
            if (value.isNullOrBlank()) remove(KEY_SERVER_URL) else putString(KEY_SERVER_URL, value.trim())
        }.commit()
    }

    fun getUsername(): String? = prefs.getString(KEY_USERNAME, null)

    fun setUsername(value: String?) {
        prefs.edit().apply {
            if (value.isNullOrBlank()) remove(KEY_USERNAME) else putString(KEY_USERNAME, value.trim())
        }.commit()
    }

    fun getSelectedWebsiteId(): String? = prefs.getString(KEY_SELECTED_WEBSITE_ID, null)

    fun setSelectedWebsiteId(value: String?) {
        prefs.edit().apply {
            if (value.isNullOrBlank()) remove(KEY_SELECTED_WEBSITE_ID) else putString(KEY_SELECTED_WEBSITE_ID, value.trim())
        }.commit()
    }

    fun clearAuth() {
        prefs.edit()
            .remove(KEY_TOKEN_CIPHER)
            .remove(KEY_TOKEN_IV)
            .remove(KEY_USERNAME)
            .remove(KEY_SELECTED_WEBSITE_ID)
            .commit()
    }

    private fun clearStoredToken() {
        prefs.edit()
            .remove(KEY_TOKEN_CIPHER)
            .remove(KEY_TOKEN_IV)
            .commit()
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun encrypt(plaintext: String, key: SecretKey): Pair<String, String> {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // Keystore must generate the GCM IV when randomized encryption is required.
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv ?: throw IllegalStateException("Keystore did not provide an IV")
        if (iv.size != IV_SIZE_BYTES) {
            throw IllegalStateException("Unexpected GCM IV length")
        }
        val encrypted = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Pair(
            android.util.Base64.encodeToString(encrypted, android.util.Base64.NO_WRAP),
            android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP)
        )
    }

    private fun decrypt(ciphertextBase64: String, ivBase64: String, key: SecretKey): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(TAG_SIZE_BITS, android.util.Base64.decode(ivBase64, android.util.Base64.NO_WRAP))
        )
        val plaintext = cipher.doFinal(android.util.Base64.decode(ciphertextBase64, android.util.Base64.NO_WRAP))
        return String(plaintext, Charsets.UTF_8)
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PREFS_NAME = "pulse_prefs"
        private const val KEY_ALIAS = "pulse_analytics_master_key"
        private const val KEY_TOKEN_CIPHER = "encrypted_token"
        private const val KEY_TOKEN_IV = "encrypted_token_iv"
        private const val KEY_SERVER_URL = "server_url"
        private const val KEY_USERNAME = "username"
        private const val KEY_SELECTED_WEBSITE_ID = "selected_website_id"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_SIZE_BYTES = 12
        private const val TAG_SIZE_BITS = 128
    }
}
