package example.identity

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Candidate Android adapter. SDK >= 30. Use one private alias per account/installation. */
class HardwareIdentity {
    data class Enrollment(val certificates: List<String>, val credentialId: String)

    private val flags = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
    private fun encode(data: ByteArray) = Base64.encodeToString(data, flags)
    private fun decode(value: String): ByteArray =
        Base64.decode(value, flags).also { require(encode(it) == value) }
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Must run off the UI thread. Inputs come from the authenticated enrollment response. */
    @Synchronized
    fun generate(alias: String, hardwarePayload: String, attestationChallenge: String, strongBox: Boolean): Enrollment {
        require(Build.VERSION.SDK_INT >= 30)
        val challenge = decode(attestationChallenge)
        require(challenge.size == 32 && MessageDigest.isEqual(
            challenge, MessageDigest.getInstance("SHA-256").digest(decode(hardwarePayload))
        ))
        require(alias.isNotBlank() && !store().containsAlias(alias))
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(spec)
            generateKeyPair()
        }
        val chain = requireNotNull(store().getCertificateChain(alias))
        require(chain.isNotEmpty())
        val id = encode(MessageDigest.getInstance("SHA-256").digest(chain[0].publicKey.encoded))
        return Enrollment(chain.map { encode(it.encoded) }, id)
    }

    /**
     * Call on the UI thread. A fresh authentication authorizes each crypto operation.
     * This is biometric user verification, not protected confirmation of the displayed text.
     */
    fun sign(
        activity: Activity, alias: String, hardwarePayload: String, title: String,
        cancellation: CancellationSignal, onResult: (Result<String>) -> Unit
    ) {
        require(Build.VERSION.SDK_INT >= 30)
        val message = decode(hardwarePayload)
        require(message.size in 1..4096)
        val operation = try {
            val key = store().getKey(alias, null) as PrivateKey
            Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        } catch (e: Exception) { onResult(Result.failure(e)); return }
        val executor = activity.mainExecutor
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton("Cancel", executor) { _, _ -> cancellation.cancel() }
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(operation), cancellation, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onResult(runCatching {
                        val approved = requireNotNull(result.cryptoObject?.signature)
                        approved.update(message)
                        encode(approved.sign())
                    })
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onResult(Result.failure(IllegalStateException("Biometric authorization failed ($errorCode)")))
                }
            }
        )
    }
}
