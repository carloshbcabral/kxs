package qualification.validity

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Time
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.CancellationException
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.CertificateValidity
import kotlinxmlsigner.evidence.certificate.NativeCertificateValidity
import kotlinxmlsigner.evidence.certificate.NativePathCertificateReader
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.PathRejection
import qualification.evidence.EvidenceObservations

private const val VALIDITY_FIELD_COUNT = 4

/**
 * Compares the native validity model and the platform certificate using a pinned synthetic leaf.
 */
internal fun EvidenceObservations.verifyValidity(der: ByteArray) {
    verifyProviderAgreement(der)
    verifyTimeEncodings()
}

private fun EvidenceObservations.verifyProviderAgreement(der: ByteArray) {
    val provider =
        der.inputStream().use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    val native = NativePathCertificateReader.read(der, isAnchor = false) {}.validity
    observed("V01-provider-agrees") { NativeCertificateValidity.agreement(native, provider) }
    observed("V02-start-disagreement") {
        rejects {
            NativeCertificateValidity.agreement(
                native.copy(notBefore = native.notBefore + 1.milliseconds),
                provider,
            )
        }
    }
    observed("V03-end-disagreement") {
        rejects {
            NativeCertificateValidity.agreement(
                native.copy(notAfter = native.notAfter - 1.milliseconds),
                provider,
            )
        }
    }
}

private fun EvidenceObservations.verifyTimeEncodings() {
    val utcStart = Instant.parse("1950-01-01T00:00:00Z")
    val utcLast = Instant.parse("2049-12-31T23:59:59Z")
    val generalizedBefore = Instant.parse("1949-12-31T23:59:59Z")
    val generalizedAfter = Instant.parse("2050-01-01T00:00:00Z")
    val utc = Asn1Time.Format.UTC
    val generalized = Asn1Time.Format.GENERALIZED
    val start = time(utcStart, utc)
    val end = time(utcLast, utc)
    observed("V04-inclusive-utc-era") {
        var hasCheckpoint = false
        val value = validity(start = start, end = end) { hasCheckpoint = true }
        check(
            hasCheckpoint && value == CertificateValidity(notBefore = utcStart, notAfter = utcLast),
        )
    }
    observed("V05-inclusive-generalized-era") {
        val value =
            validity(
                start = time(generalizedBefore, generalized),
                end = time(generalizedAfter, generalized),
            ) {}
        check(
            value ==
                CertificateValidity(notBefore = generalizedBefore, notAfter = generalizedAfter),
        )
    }
    observed("V06-equal-endpoints") {
        check(
            validity(start = start, end = start) {} ==
                CertificateValidity(notBefore = utcStart, notAfter = utcStart),
        )
    }
    observed("V07-generalized-in-utc-era") {
        rejects { validity(start = time(utcStart, generalized), end = end) {} }
    }
    observed("V08-reversed-endpoints") {
        rejects { validity(start = end, end = start) {} }
    }
    observed("V09-wrong-field-count") {
        rejects {
            NativeCertificateValidity.read(
                List(VALIDITY_FIELD_COUNT) { Asn1Sequence(listOf(start)) },
            ) {}
        }
    }
    observed("V10-wrong-time-tag") {
        rejects { validity(start = Asn1Sequence(emptyList()), end = end) {} }
    }
    observed("V11-fractional-certificate-time") {
        val fractional = Asn1Time(generalizedAfter + 1.milliseconds, generalized).encodeToTlv()
        rejects { validity(start = start, end = fractional) {} }
    }
    verifyCancellation(start, end)
}

private fun EvidenceObservations.verifyCancellation(start: Asn1Element, end: Asn1Element) {
    observed("V12-checkpoint-cancellation") {
        val cancelled = CancellationException("validity checkpoint")
        val failure = runCatching {
            validity(start = start, end = end) { throw cancelled }
        }
            .exceptionOrNull()
        check(failure === cancelled)
    }
}

private fun time(instant: Instant, format: Asn1Time.Format): Asn1Element =
    Asn1Time(instant, format).encodeToTlv()

private fun validity(
    start: Asn1Element,
    end: Asn1Element,
    checkpoint: () -> Unit,
): CertificateValidity =
    NativeCertificateValidity.read(
        List(VALIDITY_FIELD_COUNT) { Asn1Sequence(listOf(start, end)) },
        checkpoint,
    )

private inline fun rejects(operation: () -> Unit) {
    val failure = runCatching(operation).exceptionOrNull()
    check(failure is PathRejection && failure.status == OfflinePathStatus.INVALID_CERTIFICATE)
}
