package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToBoolean
import at.asitplus.awesn1.encoding.readNull

/** Schema-independent native scalar checks never descend into a primitive OCTET STRING. */
internal object ResponseWireGuard {
    private const val TIME_FIXED_BYTES: Int = 16
    private val stringTags =
        setOf(
            Asn1Element.Tag.STRING_UTF8,
            Asn1Element.Tag.STRING_UNIVERSAL,
            Asn1Element.Tag.STRING_IA5,
            Asn1Element.Tag.STRING_BMP,
            Asn1Element.Tag.STRING_T61,
            Asn1Element.Tag.STRING_PRINTABLE,
            Asn1Element.Tag.STRING_NUMERIC,
            Asn1Element.Tag.STRING_VISIBLE,
            Asn1Element.Tag.STRING_GENERAL,
            Asn1Element.Tag.STRING_GRAPHIC,
            Asn1Element.Tag.STRING_UNRESTRICTED,
            Asn1Element.Tag.STRING_VIDEOTEX,
        )
    private val primitiveTags =
        stringTags +
            setOf(
                Asn1Element.Tag.INT,
                Asn1Element.Tag.BOOL,
                Asn1Element.Tag.NULL,
                Asn1Element.Tag.OID,
                Asn1Element.Tag.BIT_STRING,
                Asn1Element.Tag.OCTET_STRING,
                Asn1Element.Tag.TIME_UTC,
                Asn1Element.Tag.TIME_GENERALIZED,
            )
    private val constructedNumbers =
        setOf(Asn1Element.Tag.SEQUENCE.tagValue, Asn1Element.Tag.SET.tagValue)

    private data class Frame(val element: Asn1Element, val depth: Int)

    fun check(root: Asn1Element, limits: TimestampStructureLimits, checkpoint: () -> Unit) =
        check(root = root, limits = limits, checkpoint = checkpoint, budget = null)

    fun check(
        root: Asn1Element,
        limits: TimestampStructureLimits,
        checkpoint: () -> Unit,
        budget: PairedTimestampBudget?,
    ) {
        val pending = ArrayDeque<Frame>()
        pending.addLast(Frame(root, depth = 1))
        var count = 0
        while (pending.isNotEmpty()) {
            checkpoint()
            val frame = pending.removeLast()
            count++
            if (count > limits.maxNodes) {
                rejectResponse(TimestampResponseRejection.NODE_LIMIT)
            }
            if (frame.depth > limits.maxDepth) {
                rejectResponse(TimestampResponseRejection.DEPTH_LIMIT)
            }
            budget?.visitNode()
            when (val element = frame.element) {
                is Asn1Structure -> {
                    structure(element)
                    for (child in element.children) {
                        pending.addLast(Frame(child, frame.depth + 1))
                    }
                }
                is Asn1Primitive -> {
                    scalar(element)
                }
            }
        }
    }

    private fun structure(element: Asn1Structure) {
        if (
            element.tag.tagClass == TagClass.UNIVERSAL &&
                Asn1Element.Tag(element.tag.tagValue, constructed = false) in primitiveTags
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        if (element.tag == Asn1Element.Tag.SET) {
            ResponseDer.sorted(element)
        }
    }

    private fun scalar(element: Asn1Primitive) {
        if (
            element.tag.tagClass == TagClass.UNIVERSAL && element.tag.tagValue in constructedNumbers
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        responseNative(TimestampResponseRejection.INVALID_DER) {
            when (element.tag) {
                Asn1Element.Tag.INT -> element.decodeToAsn1Integer()
                Asn1Element.Tag.BOOL -> element.decodeToBoolean()
                Asn1Element.Tag.NULL -> element.readNull()
                Asn1Element.Tag.OID -> ResponseDer.oid(element)
                Asn1Element.Tag.BIT_STRING -> element.asAsn1BitString()
                Asn1Element.Tag.TIME_UTC,
                Asn1Element.Tag.TIME_GENERALIZED -> time(element)
                in stringTags -> ResponseStrings.validate(element)
                else -> Unit
            }
        }
    }

    private fun time(element: Asn1Primitive) {
        if (element.contentLengthLong > FRACTION_DIGITS + TIME_FIXED_BYTES) {
            rejectResponse(TimestampResponseRejection.TIME_LIMIT)
        }
        val value = Asn1Time.decodeFromTlv(element, element.tag)
        // The decoded native value retains its original UTC/Generalized format and exact fraction.
        if (!value.encodeToTlv().derEncoded.contentEquals(element.derEncoded)) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        if (value is Asn1Time.Fractional && value.fractionalSeconds.last() == '0') {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
    }
}
