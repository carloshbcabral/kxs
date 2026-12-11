package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse

private const val MAX_REQUEST_FIELDS: Int = 6

internal object RequestDerDecoder {
    private data class Imprint(val algorithm: TimestampDigestAlgorithm, val digest: ByteArray)

    fun decode(
        encoded: ByteArray,
        limits: TimestampRequestLimits,
        checkpoint: () -> Unit,
    ): TimestampRequest {
        val tree =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                Asn1Element.parse(encoded, limit = limits.maxInputBytes.toLong())
            }
        checkpoint()
        RequestModelDepth.check(tree, limits, checkpoint)
        val children =
            requestNative(TimestampRequestRejection.INVALID_REQUEST) {
                tree.asSequence().children
            }
        if (children.size !in 2..MAX_REQUEST_FIELDS) {
            rejectRequest(TimestampRequestRejection.INVALID_REQUEST)
        }
        version(children.first())
        checkpoint()
        val imprint = imprint(children[1])
        val optional = RequestOptionalFields.read(children.drop(2), limits, checkpoint)
        checkpoint()
        return TimestampRequest(
            algorithm = imprint.algorithm,
            digest = imprint.digest,
            requestedPolicy = optional.policy,
            nonce = optional.nonce,
            requestCertificate = optional.isCertificateRequested,
        )
    }

    private fun version(element: Asn1Element) {
        if (element.tag != Asn1Element.Tag.INT) {
            rejectRequest(TimestampRequestRejection.INVALID_REQUEST)
        }
        val version =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                element.asPrimitive().decodeToInt()
            }
        if (version != 1) rejectRequest(TimestampRequestRejection.UNSUPPORTED_VERSION)
    }

    private fun imprint(element: Asn1Element): Imprint {
        val children =
            requestNative(TimestampRequestRejection.INVALID_REQUEST) {
                element.asSequence().children
            }
        if (children.size != 2) rejectRequest(TimestampRequestRejection.INVALID_REQUEST)
        val algorithm = RequestFieldValues.algorithm(children.first())
        val octets =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                children.last().asOctetString()
            }
        if (octets.contentLengthLong != algorithm.digestLength.toLong()) {
            rejectRequest(TimestampRequestRejection.DIGEST_LENGTH)
        }
        return Imprint(algorithm, octets.content)
    }
}
