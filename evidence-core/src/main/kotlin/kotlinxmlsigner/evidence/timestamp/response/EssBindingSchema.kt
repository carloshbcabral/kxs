package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal object EssBindingSchema {
    private const val MAX_ESS_FIELDS: Int = 3

    fun read(element: Asn1Element): EssBinding {
        val fields = ResponseDer.sequence(element)
        if (fields.isEmpty() || fields.size > 2) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        if (fields.size == 2) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ESS)
        }
        val certificates = ResponseDer.sequence(fields.first())
        if (certificates.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        if (certificates.size != 1) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ESS)
        }
        return certificateId(certificates.first())
    }

    private fun certificateId(element: Asn1Element): EssBinding {
        val fields = ResponseDer.sequence(element)
        if (fields.isEmpty() || fields.size > MAX_ESS_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        var index = 0
        val algorithm =
            if (fields.first().tag == Asn1Element.Tag.SEQUENCE) {
                val identifier = ResponseAlgorithms.identifier(fields[index++])
                val digest = ResponseAlgorithms.digest(identifier)
                if (digest == TimestampDigestAlgorithm.SHA_256) {
                    if (identifier.parameters == null) {
                        rejectResponse(TimestampResponseRejection.INVALID_DER)
                    }
                    // Formal DEFAULT equality with explicit NULL needs separate qualification; no
                    // normalization.
                    rejectResponse(TimestampResponseRejection.UNSUPPORTED_ESS)
                }
                digest
            } else {
                TimestampDigestAlgorithm.SHA_256
            }
        val hashElement =
            fields.getOrNull(index++)
                ?: rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        val hash =
            ResponseDer.octets(
                hashElement,
                algorithm.digestLength,
                TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH,
            )
        if (hash.size != algorithm.digestLength) {
            rejectResponse(TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH)
        }
        val issuerSerial = fields.getOrNull(index)
        if (issuerSerial != null) {
            ResponseDer.sequence(issuerSerial)
            index++
        }
        if (index != fields.size) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        return EssBinding(algorithm, hash, issuerSerial)
    }
}
