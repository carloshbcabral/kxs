package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Time
import java.security.cert.X509Certificate
import kotlin.time.Instant

internal data class CertificateValidity(val notBefore: Instant, val notAfter: Instant)

/** Native time decoding and exact agreement; no time or scalar codec is implemented here. */
internal object NativeCertificateValidity {
    private const val VALIDITY_FIELD_INDEX: Int = 3
    private const val MAX_TIME_CONTENT_BYTES: Int = 15
    private val utcStart = Instant.parse("1950-01-01T00:00:00Z")
    private val utcEnd = Instant.parse("2050-01-01T00:00:00Z")

    fun read(fields: List<Asn1Element>, checkpoint: () -> Unit): CertificateValidity {
        val values = NativePathValues.sequence(fields[VALIDITY_FIELD_INDEX])
        if (values.size != 2) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        val before = time(values.first())
        val after = time(values.last())
        if (before > after) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        checkpoint()
        return CertificateValidity(notBefore = before, notAfter = after)
    }

    fun agreement(validity: CertificateValidity, certificate: X509Certificate) {
        if (
            validity.notBefore != Instant.fromEpochMilliseconds(certificate.notBefore.time) ||
                validity.notAfter != Instant.fromEpochMilliseconds(certificate.notAfter.time)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
    }

    private fun time(element: Asn1Element): Instant = nativePath {
        if (
            element.tag != Asn1Element.Tag.TIME_UTC &&
                element.tag != Asn1Element.Tag.TIME_GENERALIZED
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        // RFC5280 certificate validity has whole seconds. Timestamp fractions are separate values.
        if (element.contentLengthLong > MAX_TIME_CONTENT_BYTES) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val native = Asn1Time.decodeFromTlv(element.asPrimitive(), element.tag)
        if (
            native is Asn1Time.Fractional ||
                !native.encodeToTlv().derEncoded.contentEquals(element.derEncoded)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val isUtcRequired = native.instant >= utcStart && native.instant < utcEnd
        if ((element.tag == Asn1Element.Tag.TIME_UTC) != isUtcRequired) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        native.instant
    }
}
