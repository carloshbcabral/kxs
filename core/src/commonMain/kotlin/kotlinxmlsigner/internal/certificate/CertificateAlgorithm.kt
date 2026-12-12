package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.readNull
import kotlinxmlsigner.internal.crypto.Sha2

/** The certificate policy is independent of the XML signature method allowlist. */
internal enum class CertificateAlgorithm(val oid: String, val digest: Sha2, val isEcdsa: Boolean) {
    RSA_SHA256("1.2.840.113549.1.1.11", Sha2.SHA_256, false),
    RSA_SHA384("1.2.840.113549.1.1.12", Sha2.SHA_384, false),
    RSA_SHA512("1.2.840.113549.1.1.13", Sha2.SHA_512, false),
    ECDSA_SHA256("1.2.840.10045.4.3.2", Sha2.SHA_256, true),
    ECDSA_SHA384("1.2.840.10045.4.3.3", Sha2.SHA_384, true),
    ECDSA_SHA512("1.2.840.10045.4.3.4", Sha2.SHA_512, true);

    private val encoded = ObjectIdentifier(oid).encodeToTlv().derEncoded

    companion object {
        fun read(inner: Asn1Element, outer: Asn1Element): CertificateAlgorithm {
            requireCertificate(inner.derEncoded.contentEquals(outer.derEncoded))
            val fields = inner.asSequence().children
            requireCertificate(fields.size in 1..2 && fields.first().tag == Asn1Element.Tag.OID)
            val oid = fields.first().derEncoded
            val algorithm =
                entries.firstOrNull { it.encoded.contentEquals(oid) }
                    ?: rejectCertificate(CertificateSignatureRejection.UNSUPPORTED_ALGORITHM)
            if (fields.size == 2) {
                val parameter = fields.last()
                if (
                    algorithm.isEcdsa ||
                        parameter.tag != Asn1Element.Tag.NULL ||
                        parameter.contentLengthLong != 0L
                ) {
                    rejectCertificate(CertificateSignatureRejection.INVALID_ALGORITHM_PARAMETERS)
                }
                parameter.asPrimitive().readNull()
            }
            return algorithm
        }
    }
}

private const val OID_LIMIT = 128

internal fun certificateOid(element: Asn1Element): String {
    requireCertificate(element.tag == Asn1Element.Tag.OID)
    requireCertificate(element.contentLengthLong in 1L..OID_LIMIT.toLong())
    val oid = ObjectIdentifier.decodeFromTlv(element.asPrimitive(), Asn1Element.Tag.OID)
    val text = oid.toString()
    requireCertificate(text.length <= OID_LIMIT)
    requireCertificate(
        ObjectIdentifier(text).encodeToTlv().derEncoded.contentEquals(element.derEncoded),
    )
    return text
}
