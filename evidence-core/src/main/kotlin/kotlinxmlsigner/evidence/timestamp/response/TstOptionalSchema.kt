package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer

internal data class ParsedTstOptional(val accuracy: TimestampAccuracy?, val values: TstOptional)

internal object TstOptionalSchema {
    private const val EXTENSION_FIELDS: Int = 3

    fun read(fields: List<Asn1Element>, checkpoint: () -> Unit): ParsedTstOptional {
        var index = 0
        val accuracy =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.SEQUENCE) {
                checkpoint()
                TstTimeSchema.accuracy(fields[index++])
            } else {
                null
            }
        val isOrdered =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.BOOL) {
                checkpoint()
                if (!ResponseDer.boolean(fields[index++])) {
                    rejectResponse(TimestampResponseRejection.INVALID_DER)
                }
                true
            } else {
                false
            }
        val nonce =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.INT) {
                checkpoint()
                nonce(fields[index++])
            } else {
                null
            }
        val tsa =
            if (fields.getOrNull(index)?.tag == ResponseDer.context(0uL, isConstructed = true)) {
                checkpoint()
                ResponseDer.single(fields[index++].asStructure().children)
            } else {
                null
            }
        val extensions =
            if (fields.getOrNull(index)?.tag == ResponseDer.context(1uL, isConstructed = true)) {
                extensions(fields[index++], checkpoint)
            } else {
                emptyList()
            }
        if (index != fields.size) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return ParsedTstOptional(
            accuracy,
            TstOptional(nonce = nonce, isOrdered = isOrdered, tsa = tsa, extensions = extensions),
        )
    }

    private fun nonce(element: Asn1Element): ResponseInteger {
        if (element.contentLengthLong > NONCE_BYTES + 1) {
            rejectResponse(TimestampResponseRejection.NONCE_LIMIT)
        }
        val value = ResponseDer.integer(element)
        if (value.sign != Asn1Integer.Sign.POSITIVE) {
            rejectResponse(TimestampResponseRejection.NONCE_MISMATCH)
        }
        if (value.magnitude.size > NONCE_BYTES) {
            rejectResponse(TimestampResponseRejection.NONCE_LIMIT)
        }
        return ResponseInteger(value.magnitude, isNegative = false)
    }

    private fun extensions(
        element: Asn1Element,
        checkpoint: () -> Unit,
    ): List<TimestampUnassessedExtension> {
        val extensions =
            ResponseDer.structure(element, ResponseDer.context(1uL, isConstructed = true)).children
        if (extensions.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val identifiers = mutableSetOf<String>()
        val result = mutableListOf<TimestampUnassessedExtension>()
        for (extension in extensions) {
            checkpoint()
            val fields = ResponseDer.sequence(extension)
            if (fields.size !in 2..EXTENSION_FIELDS) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            val oid = ResponseDer.oid(fields.first())
            if (!identifiers.add(oid)) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            if (fields.size == EXTENSION_FIELDS) {
                if (!ResponseDer.boolean(fields[1])) {
                    rejectResponse(TimestampResponseRejection.INVALID_DER)
                }
                rejectResponse(TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION)
            }
            val value =
                ResponseDer.octets(
                    fields.last(),
                    TST_INFO_BYTES,
                    TimestampResponseRejection.TSTINFO_LIMIT,
                )
            result.add(TimestampUnassessedExtension(oid, value))
        }
        return result
    }
}
