package kotlinxmlsigner.internal.soap

import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateEncodingException
import java.security.cert.X509Certificate
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

private const val X509_V3_VERSION = 3

internal fun jcaSoapVerification(
    options: SignatureVerificationOptions,
    dispatcher: CoroutineDispatcher,
): SoapPayloadVerification<PublicKey> =
    SoapPayloadVerification(options, dispatcher) { checkpoint ->
        JcaSignatureCrypto(options.rsa, checkpoint)
    }

/** Only the exact certificate independently authorized by the caller may reach JCA. */
internal class JcaSoapCertificatePin(private val expectedCertificate: X509Certificate) :
    SoapCertificatePin<PublicKey> {
    override fun verifiedKey(readToken: (maximumBytes: Int) -> ByteArray): PublicKey {
        val pinned = encodedPin()
        val raw = readToken(SigningCertificateInput.MAXIMUM_BYTES)
        if (!MessageDigest.isEqual(raw, pinned)) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        return SigningCertificateInput.publicKey(raw)
    }

    private fun encodedPin(): ByteArray {
        if (expectedCertificate.version != X509_V3_VERSION) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        val encoded =
            try {
                expectedCertificate.encoded
            } catch (_: CertificateEncodingException) {
                rejectSignature(SignatureRejection.MALFORMED_VALUE)
            }
        if (encoded.isEmpty() || encoded.size > SigningCertificateInput.MAXIMUM_BYTES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return encoded
    }
}
