package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToBoolean
import at.asitplus.awesn1.encoding.readNull

internal object RequestFieldValues {
    fun algorithm(element: Asn1Element): TimestampDigestAlgorithm {
        val children =
            requestNative(TimestampRequestRejection.INVALID_REQUEST) {
                element.asSequence().children
            }
        if (children.isEmpty() || children.size > 2) {
            rejectRequest(TimestampRequestRejection.INVALID_REQUEST)
        }
        val identifier =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                ObjectIdentifier.decodeFromTlv(children.first().asPrimitive(), Asn1Element.Tag.OID)
            }
        val algorithm =
            TimestampDigestAlgorithm.entries.firstOrNull {
                ObjectIdentifier(it.oid) == identifier
            } ?: rejectRequest(TimestampRequestRejection.UNSUPPORTED_ALGORITHM)
        if (children.size == 2) readParameters(children.last())
        return algorithm
    }

    fun policy(element: Asn1Element, limits: TimestampRequestLimits): String {
        val primitive =
            requestNative(TimestampRequestRejection.INVALID_REQUEST) {
                element.asPrimitive()
            }
        // A valid dotted OID cannot use fewer text characters than its encoded content bytes.
        if (primitive.contentLengthLong > limits.maxPolicyCharacters.toLong()) {
            rejectRequest(TimestampRequestRejection.POLICY_LIMIT)
        }
        val identifier =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                ObjectIdentifier.decodeFromTlv(primitive, Asn1Element.Tag.OID)
            }
        val text = requestNative(TimestampRequestRejection.POLICY_LIMIT) { identifier.toString() }
        if (text.length > limits.maxPolicyCharacters) {
            rejectRequest(TimestampRequestRejection.POLICY_LIMIT)
        }
        return text
    }

    fun nonce(element: Asn1Element, limits: TimestampRequestLimits): ByteArray {
        val primitive =
            requestNative(TimestampRequestRejection.INVALID_REQUEST) {
                element.asPrimitive()
            }
        // A positive INTEGER may carry one native DER sign-padding octet.
        if (primitive.contentLengthLong > limits.maxNonceBytes.toLong() + 1) {
            rejectRequest(TimestampRequestRejection.NONCE_LIMIT)
        }
        val value =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                primitive.decodeToAsn1Integer()
            }
        if (value.sign != Asn1Integer.Sign.POSITIVE) {
            rejectRequest(TimestampRequestRejection.INVALID_NONCE)
        }
        val magnitude = value.magnitude
        if (magnitude.size > limits.maxNonceBytes) {
            rejectRequest(TimestampRequestRejection.NONCE_LIMIT)
        }
        return magnitude
    }

    fun certificate(element: Asn1Element): Boolean {
        val isRequested =
            requestNative(TimestampRequestRejection.INVALID_DER) {
                element.asPrimitive().decodeToBoolean()
            }
        if (!isRequested) rejectRequest(TimestampRequestRejection.DER_DEFAULT_PRESENT)
        return isRequested
    }

    private fun readParameters(element: Asn1Element) {
        if (element.tag != Asn1Element.Tag.NULL) {
            rejectRequest(TimestampRequestRejection.INVALID_ALGORITHM_PARAMETERS)
        }
        val primitive =
            requestNative(TimestampRequestRejection.INVALID_ALGORITHM_PARAMETERS) {
                element.asPrimitive()
            }
        requestNative(TimestampRequestRejection.INVALID_DER) { primitive.readNull() }
    }
}
