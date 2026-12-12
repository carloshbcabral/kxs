package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.checkDerBounds

private const val REQUEST_TREE_NODES: Int = 8_192
private const val REQUEST_TREE_DEPTH: Int = 64

private const val MAX_REQUEST_FIELDS: Int = 6

internal object RequestDerDecoder {
    private data class Imprint(val algorithm: TimestampDigestAlgorithm, val digest: ByteArray)

    fun decode(
        encoded: ByteArray,
        limits: TimestampRequestLimits,
        checkpoint: () -> Unit,
    ): TimestampRequest {
        val tree = parse(encoded, limits, checkpoint)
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
            isCertificateRequested = optional.isCertificateRequested,
        )
    }

    private fun parse(
        encoded: ByteArray,
        limits: TimestampRequestLimits,
        checkpoint: () -> Unit,
    ): Asn1Element {
        if (encoded.size > limits.maxInputBytes) {
            rejectRequest(TimestampRequestRejection.INPUT_LIMIT)
        }
        val tree =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                Asn1Element.parse(encoded, limit = limits.maxInputBytes.toLong())
            }
        tree.checkDerBounds(
            maxNodes = REQUEST_TREE_NODES,
            maxDepth = REQUEST_TREE_DEPTH,
            checkpoint = checkpoint,
        ) {
            rejectRequest(TimestampRequestRejection.MATERIALIZATION_LIMIT)
        }
        RequestModelDepth.check(tree, limits, checkpoint)
        requestNative(TimestampRequestRejection.INVALID_DER) {
            if (!encoded.contentEquals(tree.derEncoded)) {
                rejectRequest(TimestampRequestRejection.INVALID_DER)
            }
        }
        checkpoint()
        return tree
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
