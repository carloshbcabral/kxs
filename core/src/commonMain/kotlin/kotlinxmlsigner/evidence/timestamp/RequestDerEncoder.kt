package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1

internal object RequestDerEncoder {
    fun encode(
        request: TimestampRequest,
        limits: TimestampRequestLimits,
        checkpoint: () -> Unit,
    ): ByteArray {
        val nonce = request.nonce
        if (nonce != null && nonce.size > limits.maxNonceBytes) {
            rejectRequest(TimestampRequestRejection.NONCE_LIMIT)
        }
        val policy = policy(request.requestedPolicy, limits)
        checkpoint()
        val tree =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                requestTree(request, nonce, policy)
            }
        RequestModelDepth.check(tree, limits, checkpoint)
        if (tree.overallLengthLong > limits.maxOutputBytes.toLong()) {
            rejectRequest(TimestampRequestRejection.OUTPUT_LIMIT)
        }
        checkpoint()
        val encoded = requestNative(TimestampRequestRejection.INVALID_DER) { tree.derEncoded }
        checkpoint()
        return encoded
    }

    private fun policy(value: String?, limits: TimestampRequestLimits): ObjectIdentifier? {
        if (value == null) return null
        if (value.length > limits.maxPolicyCharacters) {
            rejectRequest(TimestampRequestRejection.POLICY_LIMIT)
        }
        return requestNative(TimestampRequestRejection.INVALID_POLICY) { ObjectIdentifier(value) }
    }

    private fun requestTree(
        request: TimestampRequest,
        nonce: ByteArray?,
        policy: ObjectIdentifier?,
    ): Asn1Sequence {
        val children = mutableListOf<Asn1Element>()
        children.add(Asn1.Int(1))
        children.add(
            Asn1.Sequence {
                +Asn1.Sequence { +ObjectIdentifier(request.algorithm.oid) }
                +Asn1.OctetString(request.digest)
            },
        )
        if (policy != null) children.add(policy.encodeToTlv())
        if (nonce != null) children.add(Asn1.Int(Asn1Integer.fromUnsignedByteArray(nonce)))
        if (request.isCertificateRequested) children.add(Asn1.Bool(true))
        return Asn1Sequence(children)
    }
}
