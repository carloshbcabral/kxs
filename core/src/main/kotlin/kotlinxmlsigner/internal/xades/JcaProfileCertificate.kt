package kotlinxmlsigner.internal.xades

import java.security.MessageDigest
import java.text.Normalizer
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SigningCertificateInput

private val issuerSerialV2 =
    ProfileIssuerSerialV2(
        ProfileIssuerName { text -> Normalizer.normalize(text, Normalizer.Form.NFC) },
    )

/** Uses the already parsed certificate and the exact DER owned by this operation. */
internal class JcaProfileCertificate(
    private val certificate: XadesSigningCertificate,
    private val crypto: SignatureCrypto,
    private val checkpoint: () -> Unit,
) : ProfileCertificateIdentity, IssuerSerialIdentity {
    override val maximumCertificateBytes: Int
        get() = SigningCertificateInput.MAXIMUM_BYTES

    override fun matchesDigest(digest: ByteArray): Boolean =
        MessageDigest.isEqual(digest, crypto.digest(certificate.der))

    override fun matchesEmbedded(encoded: ByteArray): Boolean =
        MessageDigest.isEqual(encoded, certificate.der)

    override fun matchesIssuer(name: String, readSerial: () -> String): Boolean {
        val principal =
            try {
                X500Principal(name)
            } catch (_: IllegalArgumentException) {
                semanticReject("ISSUER_NAME_INVALID")
            }
        val serial =
            readSerial().trim().toBigIntegerOrNull() ?: semanticReject("ISSUER_SERIAL_INVALID")
        return principal == certificate.certificate.issuerX500Principal &&
            serial == certificate.certificate.serialNumber
    }

    override fun encodedIssuer(): ByteArray = certificate.certificate.issuerX500Principal.encoded

    override fun serialNumberBytes(): ByteArray = certificate.certificate.serialNumber.toByteArray()

    override fun checkIssuerSerialV2(encoded: ByteArray) {
        issuerSerialV2.check(encoded, this, checkpoint)
    }
}
