package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Time
import kotlin.time.Instant

internal object CmsOptionalAttributes {
    private val rsaIdentifiers =
        setOf(RSA_OID, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13")

    private val utcLowerBound = Instant.parse("1950-01-01T00:00:00Z")
    private val utcUpperBound = Instant.parse("2050-01-01T00:00:00Z")

    fun signingTime(element: Asn1Element) {
        if (
            element.tag != Asn1Element.Tag.TIME_UTC &&
                element.tag != Asn1Element.Tag.TIME_GENERALIZED
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        val value =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Time.decodeFromTlv(element.asPrimitive(), element.tag)
            }
        if (value is Asn1Time.Fractional) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        val isUtcRequired = value.instant in utcLowerBound..<utcUpperBound
        if (isUtcRequired != (element.tag == Asn1Element.Tag.TIME_UTC)) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
    }

    fun protection(element: Asn1Element, signer: CmsSigner) {
        val fields = ResponseDer.sequence(element)
        if (
            fields.size != 2 || fields.last().tag != ResponseDer.context(1uL, isConstructed = true)
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        if (ResponseAlgorithms.digest(fields.first()) != signer.digest) {
            rejectResponse(TimestampResponseRejection.ALGORITHM_MISMATCH)
        }
        val protected = ResponseAlgorithms.fields(fields.last().asStructure().children)
        if (
            protected.oid != signer.signatureAlgorithm.oid ||
                !parametersMatch(first = protected, second = signer.signatureAlgorithm)
        ) {
            rejectResponse(TimestampResponseRejection.ALGORITHM_MISMATCH)
        }
    }

    private fun parametersMatch(first: AlgorithmIdentifier, second: AlgorithmIdentifier): Boolean {
        if (first.oid in rsaIdentifiers) {
            ResponseAlgorithms.nullOrAbsent(first)
            ResponseAlgorithms.nullOrAbsent(second)
            return true
        }
        return first.parameters == null && second.parameters == null
    }
}
