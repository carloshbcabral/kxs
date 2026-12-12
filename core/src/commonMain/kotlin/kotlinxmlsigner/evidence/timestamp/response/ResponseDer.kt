package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToBoolean
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.checkDerBounds

internal object ResponseDer {
    private const val MATERIALIZED_NODES = 8_192
    private const val MATERIALIZED_DEPTH = 64

    fun parse(
        bytes: ByteArray,
        limits: TimestampResponseLimits,
        checkpoint: () -> Unit,
        budget: PairedTimestampBudget? = null,
        onOversized: (Asn1Element) -> Nothing = {
            rejectResponse(TimestampResponseRejection.MATERIALIZATION_LIMIT)
        },
    ): Asn1Element {
        checkpoint()
        val tree =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Element.parse(bytes, limit = bytes.size.toLong())
            }
        tree.checkDerBounds(
            maxNodes = MATERIALIZED_NODES,
            maxDepth = MATERIALIZED_DEPTH,
            checkpoint = checkpoint,
        ) {
            onOversized(tree)
        }
        ResponseWireGuard.check(
            root = tree,
            limits = limits.structure,
            checkpoint = checkpoint,
            budget = budget,
        )
        responseNative(TimestampResponseRejection.INVALID_DER) {
            if (!tree.derEncoded.contentEquals(bytes)) {
                rejectResponse(TimestampResponseRejection.INVALID_DER)
            }
        }
        checkpoint()
        return tree
    }

    fun sequence(element: Asn1Element): List<Asn1Element> =
        responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
            element.asSequence().children
        }

    fun structure(element: Asn1Element, tag: Asn1Element.Tag): Asn1Structure {
        if (element.tag != tag) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return responseNative(TimestampResponseRejection.INVALID_RESPONSE) { element.asStructure() }
    }

    fun oid(element: Asn1Element): String {
        if (element.contentLengthLong > POLICY_CHARACTERS) {
            rejectResponse(TimestampResponseRejection.OID_LIMIT)
        }
        val text =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                ObjectIdentifier.decodeFromTlv(element.asPrimitive(), Asn1Element.Tag.OID)
                    .toString()
            }
        if (text.length > POLICY_CHARACTERS) {
            rejectResponse(TimestampResponseRejection.OID_LIMIT)
        }
        return text
    }

    fun octets(element: Asn1Element, limit: Int, reason: TimestampResponseRejection): ByteArray {
        val octets =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) { element.asOctetString() }
        if (octets.contentLengthLong > limit) {
            rejectResponse(reason)
        }
        return responseNative(TimestampResponseRejection.INVALID_DER) { octets.content }
    }

    fun integer(element: Asn1Element): Asn1Integer =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            element.asPrimitive().decodeToAsn1Integer()
        }

    fun boolean(element: Asn1Element): Boolean =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            element.asPrimitive().decodeToBoolean()
        }

    fun encoded(element: Asn1Element, limit: Int, reason: TimestampResponseRejection): ByteArray {
        if (element.overallLengthLong > limit) {
            rejectResponse(reason)
        }
        return responseNative(TimestampResponseRejection.INVALID_DER) { element.derEncoded }
    }

    fun context(number: ULong, isConstructed: Boolean): Asn1Element.Tag =
        Asn1Element.Tag(number, constructed = isConstructed, tagClass = TagClass.CONTEXT_SPECIFIC)

    fun single(elements: List<Asn1Element>): Asn1Element {
        if (elements.size != 1) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return elements.first()
    }

    fun sorted(
        structure: Asn1Structure,
        reason: TimestampResponseRejection = TimestampResponseRejection.INVALID_DER,
    ) {
        if (
            !responseNative(TimestampResponseRejection.INVALID_DER) { structure.isActuallySorted }
        ) {
            rejectResponse(reason)
        }
    }
}
