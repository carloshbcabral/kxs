package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateLayout
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits

internal data class NativePathCertificate(
    val validity: CertificateValidity,
    val key: NativePathKey,
)

/** Bound native parsing and schema selection happen before any platform certificate factory. */
internal object NativePathCertificateReader {
    private const val CERTIFICATE_FIELDS: Int = 3
    private const val SIGNATURE_INDEX: Int = 1
    private val versionTag =
        Asn1Element.Tag(0uL, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

    fun read(bytes: ByteArray, isAnchor: Boolean, checkpoint: () -> Unit): NativePathCertificate =
        nativePath {
            checkpoint()
            val root = Asn1Element.parse(bytes, limit = bytes.size.toLong())
            ResponseWireGuard.check(
                root,
                TimestampStructureLimits(maxDepth = WIRE_DEPTH, maxNodes = WIRE_NODES),
                checkpoint,
            )
            if (!root.derEncoded.contentEquals(bytes)) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            val certificate = NativePathValues.sequence(root)
            if (certificate.size != CERTIFICATE_FIELDS) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            val tbs = NativePathValues.sequence(certificate.first())
            val spki = ResponseCertificateLayout.subjectPublicKeyInfo(tbs, checkpoint)
            val fields = if (tbs.firstOrNull()?.tag == versionTag) tbs.drop(1) else tbs
            CertificateSignaturePolicy.check(
                inner = fields[SIGNATURE_INDEX],
                outer = certificate[SIGNATURE_INDEX],
                isAnchor = isAnchor,
            )
            val bits = certificate.last().asPrimitive().asAsn1BitString()
            if (bits.numPaddingBits != 0.toByte()) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            val key = CertificatePublicKeyPolicy.read(spki, checkpoint)
            val validity = NativeCertificateValidity.read(fields, checkpoint)
            checkpoint()
            NativePathCertificate(validity = validity, key = key)
        }
}
