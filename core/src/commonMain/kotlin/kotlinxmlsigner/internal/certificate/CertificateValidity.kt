package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Time
import kotlin.time.Instant

internal data class CertificateValidity(val notBefore: Instant, val notAfter: Instant) {
    companion object {
        private const val MAX_TIME_CONTENT_BYTES = 15
        private val utcStart = Instant.parse("1950-01-01T00:00:00Z")
        private val utcEnd = Instant.parse("2050-01-01T00:00:00Z")

        fun read(element: Asn1Element): CertificateValidity {
            val values = element.asSequence().children
            requireCertificate(values.size == 2)
            val before = time(values.first())
            val after = time(values.last())
            requireCertificate(before <= after)
            return CertificateValidity(notBefore = before, notAfter = after)
        }

        private fun time(element: Asn1Element): Instant {
            val tag = element.tag
            requireCertificate(
                tag == Asn1Element.Tag.TIME_UTC || tag == Asn1Element.Tag.TIME_GENERALIZED,
            )
            requireCertificate(element.contentLengthLong <= MAX_TIME_CONTENT_BYTES)
            val native = Asn1Time.decodeFromTlv(element.asPrimitive(), tag)
            requireCertificate(native !is Asn1Time.Fractional)
            requireCertificate(native.encodeToTlv().derEncoded.contentEquals(element.derEncoded))
            val isUtc = native.instant >= utcStart && native.instant < utcEnd
            requireCertificate((tag == Asn1Element.Tag.TIME_UTC) == isUtc)
            return native.instant
        }
    }
}

internal fun CertificateValidity.check(date: Instant) {
    if (date < notBefore) rejectPath(CertificatePathStatus.NOT_YET_VALID_AT_CALLER_DATE)
    if (date > notAfter) rejectPath(CertificatePathStatus.EXPIRED_AT_CALLER_DATE)
}
