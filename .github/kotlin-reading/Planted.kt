// Faults planted on purpose: the analysis has to report them, or its silence on the helper means nothing.
package example.identity

import android.content.Context
import android.util.Log
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

fun plantedLog(password: String) {
    Log.d("planted", "password: $password")
}

fun plantedStorage(context: Context, password: String) {
    context.getSharedPreferences("planted", Context.MODE_PRIVATE).edit().putString("password", password).apply()
}

fun plantedHash(password: String): ByteArray = MessageDigest.getInstance("MD5").digest(password.toByteArray())

fun plantedCipher(key: ByteArray, text: ByteArray): ByteArray =
    Cipher.getInstance("DES/ECB/PKCS5Padding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DES")) }.doFinal(text)

fun plantedTrust(): SSLContext = SSLContext.getInstance("TLS").apply {
    init(null, arrayOf(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }), null)
}
