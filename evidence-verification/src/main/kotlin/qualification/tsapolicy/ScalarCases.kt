package qualification.tsapolicy

import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import kotlinxmlsigner.evidence.timestamp.response.CertificatePurposeSchema
import kotlinxmlsigner.evidence.timestamp.response.ResponseAlgorithms
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateExtensions
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.ResponseOperation
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TstTimeSchema
import qualification.evidence.EvidenceObservations

private const val WIRE_SEGMENT_COUNT = 130
private const val TEXT_SEGMENT_COUNT = 64

internal fun EvidenceObservations.verifyScalarBoundaries(operation: ResponseOperation) {
    observed("P25-oid-wire-budget") {
        val oid = ObjectIdentifier("1.2" + ".1".repeat(WIRE_SEGMENT_COUNT)).encodeToTlv()
        rejects(TimestampResponseRejection.OID_LIMIT) { ResponseDer.oid(oid) }
    }
    observed("P26-oid-text-budget") {
        val oid = ObjectIdentifier("1.2" + ".12".repeat(TEXT_SEGMENT_COUNT)).encodeToTlv()
        rejects(TimestampResponseRejection.OID_LIMIT) { ResponseDer.oid(oid) }
    }
    observed("P27-duplicate-extension-identity") {
        val extension = element("300606022a030400")
        val wrapper = Asn1.ExplicitlyTagged(3uL) { +Asn1Sequence(listOf(extension, extension)) }
        rejects(TimestampResponseRejection.INVALID_RESPONSE) {
            ResponseCertificateExtensions.read(listOf(wrapper), operation)
        }
    }
    observed("P28-key-usage-named-bits-not-minimal") {
        rejects(TimestampResponseRejection.INVALID_DER) {
            CertificatePurposeSchema.usage(element("040403020680"), operation)
        }
    }
    observed("P29-unexpected-version-value") {
        rejects(TimestampResponseRejection.UNSUPPORTED_VERSION) {
            ResponseAlgorithms.version(element("020102"), expected = 1)
        }
    }
    observed("P30-empty-accuracy-fields") {
        val accuracy = TstTimeSchema.accuracy(element("3000"))
        check(accuracy.seconds == 0L && accuracy.milliseconds == 0 && accuracy.microseconds == 0)
    }
}
