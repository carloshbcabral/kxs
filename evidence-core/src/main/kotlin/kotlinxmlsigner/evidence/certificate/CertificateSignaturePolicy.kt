package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.readNull

/** Closed certificate-chain signature policy independent of provider defaults. */
internal object CertificateSignaturePolicy {
    private val rsa =
        setOf("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13")
    private val ec = setOf("1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4")

    fun check(inner: Asn1Element, outer: Asn1Element, isAnchor: Boolean) {
        if (!inner.derEncoded.contentEquals(outer.derEncoded)) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val fields = NativePathValues.sequence(inner)
        if (fields.isEmpty() || fields.size > 2) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        val oid = NativePathValues.oid(fields.first(), OfflinePathStatus.INVALID_CERTIFICATE)
        // The explicitly trusted anchor's self-signature is not part of the certification path.
        if (isAnchor) return
        when (oid) {
            in rsa -> {
                fields.getOrNull(1)?.let { parameter ->
                    nativePath(OfflinePathStatus.INVALID_ALGORITHM_PARAMETERS) {
                        parameter.asPrimitive().readNull()
                    }
                }
            }
            in ec -> {
                if (fields.size != 1) rejectPath(OfflinePathStatus.INVALID_ALGORITHM_PARAMETERS)
            }
            else -> {
                rejectPath(OfflinePathStatus.UNSUPPORTED_ALGORITHM)
            }
        }
    }
}
