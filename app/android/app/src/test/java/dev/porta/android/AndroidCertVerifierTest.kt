package dev.porta.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import portamobile.AndroidCertVerifier
import java.security.cert.CRLReason
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateRevokedException
import java.util.Date
import javax.security.auth.x500.X500Principal

class AndroidCertVerifierTest {
    @Test
    fun rejectsEmptyOrMalformedCertificateChain() {
        val empty = AndroidCertVerifier.verifyCertificateChain(
            serverName = "porta-jp.i-csu.org",
            authMethod = "RSA",
            allowedEkus = arrayOf("1.3.6.1.5.5.7.3.1"),
            ocspResponse = null,
            timeMillis = System.currentTimeMillis(),
            certChain = emptyArray(),
        )
        assertEquals(AndroidCertVerifier.STATUS_INVALID_ENCODING, empty.code)

        val malformed = AndroidCertVerifier.verifyCertificateChain(
            serverName = "porta-jp.i-csu.org",
            authMethod = "RSA",
            allowedEkus = arrayOf("1.3.6.1.5.5.7.3.1"),
            ocspResponse = null,
            timeMillis = System.currentTimeMillis(),
            certChain = arrayOf(byteArrayOf(1, 2, 3, 4)),
        )
        assertEquals(AndroidCertVerifier.STATUS_INVALID_ENCODING, malformed.code)
    }

    @Test
    fun onlyExplicitRevocationIsClassifiedAsRevoked() {
        val missingOcsp = CertPathValidatorException(
            "Certificate does not specify OCSP responder",
            null,
            null,
            -1,
            CertPathValidatorException.BasicReason.UNSPECIFIED,
        )
        assertFalse(AndroidCertVerifier.isExplicitRevocation(missingOcsp))

        val undetermined = CertPathValidatorException(
            "Unable to determine revocation status due to network error",
            null,
            null,
            -1,
            CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS,
        )
        assertFalse(AndroidCertVerifier.isExplicitRevocation(undetermined))

        val revokedReason = CertPathValidatorException(
            "Certificate has been revoked",
            null,
            null,
            -1,
            CertPathValidatorException.BasicReason.REVOKED,
        )
        assertTrue(AndroidCertVerifier.isExplicitRevocation(revokedReason))

        val revokedCause = CertPathValidatorException(
            "PKIX path validation failed",
            CertificateRevokedException(
                Date(1_700_000_000_000L),
                CRLReason.KEY_COMPROMISE,
                X500Principal("CN=Test CA"),
                emptyMap(),
            ),
            null,
            -1,
            CertPathValidatorException.BasicReason.UNSPECIFIED,
        )
        assertTrue(AndroidCertVerifier.isExplicitRevocation(revokedCause))
    }
}
