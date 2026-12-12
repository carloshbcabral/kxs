package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Integer
import kotlinxmlsigner.internal.certificate.CertificateExtensions
import kotlinxmlsigner.internal.certificate.CertificateName
import kotlinxmlsigner.internal.certificate.CertificateValidity
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.certificateDer
import kotlinxmlsigner.internal.certificate.requireCertificate
import kotlinxmlsigner.internal.crypto.ReferenceDigests

private const val ISSUER = 2
private const val VALIDITY = 3
private const val SUBJECT = 4
private const val PUBLIC_KEY = 5

private val issuerHint = ProfileIssuerSerialV2(ProfileIssuerName(::composeIssuerText))

/** The operation owns the bounded DER. Identity and digest comparisons use those exact bytes. */
internal class DerProfileCertificate(
    private val der: ByteArray,
    private val checkpoint: () -> Unit,
) : ProfileCertificateIdentity, IssuerSerialIdentity {
    private val digest = ReferenceDigests(checkpoint = checkpoint)
    private val envelope = SignedCertificate.read(der, checkpoint)
    private val fields = envelope.fields

    init {
        val _ = envelope.algorithm
        requireCertificate(envelope.signatureBytes().isNotEmpty())
        val _ = CertificateExtensions.read(fields, checkpoint)
        certificateDer {
            val _ = CertificateName.read(fields[ISSUER])
            val _ = CertificateValidity.read(fields[VALIDITY])
            val _ = CertificateName.read(fields[SUBJECT])
        }
    }

    override val maximumCertificateBytes: Int
        get() = SignedCertificate.MAX_BYTES

    val spki: ByteArray
        get() = fields[PUBLIC_KEY].derEncoded

    override fun matchesDigest(digest: ByteArray): Boolean =
        this.digest.matchesDigest(canonicalBytes = der, expected = digest)

    override fun matchesEmbedded(encoded: ByteArray): Boolean {
        if (encoded.size != der.size) return false
        var difference = 0
        for (index in der.indices) {
            difference = difference or (der[index].toInt() xor encoded[index].toInt())
        }
        return difference == 0
    }

    override fun matchesIssuer(name: String, readSerial: () -> String): Boolean {
        val supplied = ClassicIssuer.parse(name)
        val serial = Asn1Integer.fromTwosComplement(serialNumberBytes())
        val isSameSerial = matchesSerial(readSerial(), serial)
        return supplied.matches(fields[ISSUER]) && isSameSerial
    }

    override fun encodedIssuer(): ByteArray = fields[ISSUER].derEncoded

    override fun serialNumberBytes(): ByteArray = fields.first().asPrimitive().content.copyOf()

    override fun checkIssuerSerialV2(encoded: ByteArray) {
        checkIssuerHint(encoded, checkpoint)
        issuerHint.check(encoded, this, checkpoint)
    }
}
