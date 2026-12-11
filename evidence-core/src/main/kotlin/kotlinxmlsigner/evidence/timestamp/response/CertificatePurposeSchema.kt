package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.asAsn1BitString

internal object CertificatePurposeSchema {
    private const val KEY_USAGE_BITS: Int = 9

    fun eku(element: Asn1Element, operation: ResponseOperation): List<String> {
        val inner = inner(element, operation)
        if (inner.tag != Asn1Element.Tag.SEQUENCE) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        val fields = ResponseDer.sequence(inner)
        if (fields.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        val oids = fields.map { field ->
            operation.checkpoint()
            ResponseDer.oid(field)
        }
        if (oids.distinct().size != oids.size) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        return oids
    }

    fun usage(element: Asn1Element, operation: ResponseOperation): BooleanArray {
        val inner = inner(element, operation)
        if (inner.tag != Asn1Element.Tag.BIT_STRING) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_KEY_USAGE)
        }
        val bits =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                inner.asPrimitive().asAsn1BitString()
            }
        if (bits.sizeBits > KEY_USAGE_BITS) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_KEY_USAGE)
        }
        val set = bits.toBitSet()
        if (bits.sizeBits > 0 && !set[bits.sizeBits - 1]) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        return BooleanArray(KEY_USAGE_BITS) {
            it.toLong() < bits.sizeBits && set[it.toLong()]
        }
    }

    fun constraints(element: Asn1Element, operation: ResponseOperation): Boolean {
        val inner = inner(element, operation)
        if (inner.tag != Asn1Element.Tag.SEQUENCE) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        val fields = ResponseDer.sequence(inner)
        if (fields.size > 2) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        var index = 0
        val isAuthority =
            if (fields.firstOrNull()?.tag == Asn1Element.Tag.BOOL) {
                index++
                if (!ResponseDer.boolean(fields.first())) {
                    rejectResponse(TimestampResponseRejection.INVALID_DER)
                }
                true
            } else {
                false
            }
        if (fields.getOrNull(index) != null) {
            val pathLength = ResponseDer.integer(fields[index++])
            if (!isAuthority || pathLength.sign != Asn1Integer.Sign.POSITIVE) {
                rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
            }
        }
        if (index != fields.size) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        return isAuthority
    }

    private fun inner(element: Asn1Element, operation: ResponseOperation): Asn1Element {
        val bytes =
            ResponseDer.octets(
                element,
                operation.limits.certificates.maxCertificateBytes,
                TimestampResponseRejection.CERTIFICATE_LIMIT,
            )
        return ResponseDer.parse(
            bytes = bytes,
            limits = operation.limits,
            checkpoint = operation.checkpoint,
            budget = operation.budget,
        )
    }
}
