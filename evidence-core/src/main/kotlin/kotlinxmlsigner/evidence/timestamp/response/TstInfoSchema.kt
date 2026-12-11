package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer

private const val TST_FIELDS: Int = 10
private const val TST_MANDATORY_FIELDS: Int = 5

internal object TstInfoSchema {
    fun read(bytes: ByteArray, operation: ResponseOperation): ParsedTstInfo {
        val fields =
            ResponseDer.sequence(
                ResponseDer.parse(
                    bytes = bytes,
                    limits = operation.limits,
                    checkpoint = operation.checkpoint,
                    budget = operation.budget,
                ),
            )
        if (fields.size !in TST_MANDATORY_FIELDS..TST_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        ResponseAlgorithms.version(fields.first(), 1)
        val policy = ResponseDer.oid(fields[1])
        val imprint = imprint(fields[2])
        val serial = ResponseDer.integer(fields[3])
        val time = TstTimeSchema.read(fields[4])
        val optional =
            TstOptionalSchema.read(fields.drop(TST_MANDATORY_FIELDS), operation.checkpoint)
        return ParsedTstInfo(
            policy = policy,
            imprint = imprint,
            serial = ResponseInteger(serial.magnitude, serial.sign == Asn1Integer.Sign.NEGATIVE),
            time = time,
            accuracy = optional.accuracy,
            optional = optional.values,
        )
    }

    private fun imprint(element: Asn1Element): ResponseImprint {
        val fields = ResponseDer.sequence(element)
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val algorithm = ResponseAlgorithms.digest(fields.first())
        val digest =
            ResponseDer.octets(
                fields.last(),
                algorithm.digestLength,
                TimestampResponseRejection.IMPRINT_MISMATCH,
            )
        if (digest.size != algorithm.digestLength) {
            rejectResponse(TimestampResponseRejection.IMPRINT_MISMATCH)
        }
        return ResponseImprint(algorithm, digest)
    }
}
