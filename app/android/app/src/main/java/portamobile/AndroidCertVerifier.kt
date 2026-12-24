package portamobile

import android.net.http.X509TrustManagerExtensions
import android.os.Build
import android.util.Log
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CertificateParsingException
import java.security.cert.CertificateRevokedException
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.X509Certificate
import java.util.Date
import java.util.EnumSet
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Result returned to Rust JNI from [AndroidCertVerifier.verifyCertificateChain].
 * Kept un-obfuscated via `proguard-rules.pro`.
 */
class CertVerificationResult(
    @JvmField val code: Int,
    @JvmField val message: String? = null,
)

/**
 * Android TLS server certificate verifier backed by Android's system
 * [X509TrustManagerExtensions] (`AndroidCAStore`, including OS trust-store
 * updates, Android `CertBlocklist`, and Certificate Transparency).
 *
 * Unlike `rustls-platform-verifier-android` 0.1.x/0.2.x, this verifier:
 * - Never performs blocking, un-`VpnService.protect()`-ed cleartext HTTP CRL
 *   downloads (which leak gateway Let's Encrypt CRL shards in cleartext, stall
 *   Tokio workers during VPN reconnects, and trigger false `Revoked` errors
 *   when any `CertPathValidatorException` occurs).
 * - Still validates server-stapled OCSP responses with `NO_FALLBACK` when
 *   present and maps *only* explicit `BasicReason.REVOKED` /
 *   [CertificateRevokedException] to [STATUS_REVOKED].
 */
object AndroidCertVerifier {
    private const val TAG = "PortaCertVerifier"

    const val STATUS_OK = 0
    const val STATUS_UNAVAILABLE = 1
    const val STATUS_EXPIRED = 2
    const val STATUS_UNKNOWN_CERT = 3
    const val STATUS_REVOKED = 4
    const val STATUS_INVALID_ENCODING = 5
    const val STATUS_INVALID_EXTENSION = 6

    private val certFactory: CertificateFactory = CertificateFactory.getInstance("X.509")

    @get:Synchronized
    private val systemKeystore: KeyStore? by lazy {
        try {
            KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        } catch (_: KeyStoreException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    @get:Synchronized
    private val systemTrustManager: X509TrustManagerExtensions? by lazy {
        createTrustManager(systemKeystore)
    }

    private fun createTrustManager(keystore: KeyStore?): X509TrustManagerExtensions? {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(keystore)
        val managers = try {
            factory.trustManagers
        } catch (e: RuntimeException) {
            Log.w(TAG, "exception creating TrustManager: $e")
            return null
        }
        for (manager in managers) {
            if (manager is X509TrustManager) {
                return X509TrustManagerExtensions(manager)
            }
        }
        Log.e(TAG, "failed to find an X509TrustManager")
        return null
    }

    @JvmStatic
    fun verifyCertificateChain(
        serverName: String,
        authMethod: String,
        allowedEkus: Array<String>,
        ocspResponse: ByteArray?,
        timeMillis: Long,
        certChain: Array<ByteArray>,
    ): CertVerificationResult {
        if (certChain.isEmpty()) {
            return CertVerificationResult(STATUS_INVALID_ENCODING, "empty certificate chain")
        }
        val certificateChain = ArrayList<X509Certificate>(certChain.size)
        for (certBytes in certChain) {
            val cert = try {
                certFactory.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate
            } catch (_: Exception) {
                return CertVerificationResult(STATUS_INVALID_ENCODING, "malformed X.509 certificate")
            }
            certificateChain.add(cert)
        }

        val endEntity = certificateChain[0]
        try {
            endEntity.checkValidity(Date(timeMillis))
        } catch (_: CertificateExpiredException) {
            return CertVerificationResult(STATUS_EXPIRED, "certificate expired")
        } catch (_: CertificateNotYetValidException) {
            return CertVerificationResult(STATUS_EXPIRED, "certificate not yet valid")
        }

        if (!verifyCertUsage(endEntity, allowedEkus)) {
            return CertVerificationResult(STATUS_INVALID_EXTENSION, "disallowed extended key usage")
        }

        val trustManager = systemTrustManager
            ?: return CertVerificationResult(STATUS_UNAVAILABLE, "system trust store unavailable")

        val validChain = try {
            trustManager.checkServerTrusted(
                certificateChain.toTypedArray(),
                authMethod,
                serverName,
            )
        } catch (e: CertificateException) {
            var cause: Throwable? = e
            while (cause != null) {
                if (cause is CertificateExpiredException || cause is CertificateNotYetValidException) {
                    return CertVerificationResult(STATUS_EXPIRED, cause.toString())
                }
                val next = cause.cause
                if (next === cause) break
                cause = next
            }
            return CertVerificationResult(STATUS_UNKNOWN_CERT, e.toString())
        }

        // Validate server-stapled OCSP locally without ever initiating cleartext
        // network CRL/OCSP requests (NO_FALLBACK).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N &&
            ocspResponse != null &&
            ocspResponse.isNotEmpty()
        ) {
            val keystore = systemKeystore
            if (keystore != null) {
                try {
                    val params = PKIXBuilderParameters(keystore, null)
                    val validator = CertPathValidator.getInstance("PKIX")
                    val checker = validator.revocationChecker as PKIXRevocationChecker
                    checker.options = EnumSet.of(
                        PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                        PKIXRevocationChecker.Option.NO_FALLBACK,
                        PKIXRevocationChecker.Option.SOFT_FAIL,
                    )
                    checker.ocspResponses = mapOf(endEntity to ocspResponse)
                    params.certPathCheckers = listOf(checker)
                    params.isRevocationEnabled = false
                    validator.validate(certFactory.generateCertPath(validChain), params)
                } catch (e: CertPathValidatorException) {
                    if (isExplicitRevocation(e)) {
                        return CertVerificationResult(STATUS_REVOKED, e.toString())
                    }
                    Log.w(TAG, "ignoring non-revocation stapled OCSP validation error: $e")
                } catch (e: Exception) {
                    Log.w(TAG, "ignoring stapled OCSP setup error: $e")
                }
            }
        }

        return CertVerificationResult(STATUS_OK)
    }

    internal fun verifyCertUsage(
        certificate: X509Certificate,
        allowedEkus: Array<String>,
    ): Boolean {
        val ekus = try {
            certificate.extendedKeyUsage
        } catch (_: CertificateParsingException) {
            return false
        } catch (_: NullPointerException) {
            return false
        } ?: return true

        return ekus.any { allowedEkus.contains(it) }
    }

    internal fun isExplicitRevocation(error: CertPathValidatorException): Boolean {
        if (error.reason == CertPathValidatorException.BasicReason.REVOKED) {
            return true
        }
        var cause: Throwable? = error.cause
        while (cause != null) {
            if (cause is CertificateRevokedException) {
                return true
            }
            if (cause is CertPathValidatorException &&
                cause.reason == CertPathValidatorException.BasicReason.REVOKED
            ) {
                return true
            }
            val next = cause.cause
            if (next === cause) break
            cause = next
        }
        return false
    }
}
