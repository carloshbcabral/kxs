package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.decodeToLong

private const val TIME_FIXED_BYTES: Int = 16
private const val SUBSECOND_MAXIMUM: Int = 999

internal object TstTimeSchema {
    fun read(element: Asn1Element): TimestampGenerationTime {
        if (element.tag != Asn1Element.Tag.TIME_GENERALIZED) {
            rejectResponse(TimestampResponseRejection.INVALID_TIME)
        }
        if (element.contentLengthLong > FRACTION_DIGITS + TIME_FIXED_BYTES) {
            rejectResponse(TimestampResponseRejection.TIME_LIMIT)
        }
        val native =
            responseNative(TimestampResponseRejection.INVALID_TIME) {
                Asn1Time.decodeFromTlv(element.asPrimitive(), Asn1Element.Tag.TIME_GENERALIZED)
            }
        val fraction = if (native is Asn1Time.Fractional) native.fractionalSeconds else null
        if (fraction != null && (fraction.length > FRACTION_DIGITS || fraction.last() == '0')) {
            rejectResponse(TimestampResponseRejection.INVALID_TIME)
        }
        return TimestampGenerationTime(native.instant, fraction)
    }

    fun accuracy(element: Asn1Element): TimestampAccuracy {
        val fields = ResponseDer.sequence(element)
        var index = 0
        val seconds =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.INT) {
                val value =
                    responseNative(TimestampResponseRejection.INVALID_ACCURACY) {
                        fields[index++].asPrimitive().decodeToLong()
                    }
                if (value < 0) {
                    rejectResponse(TimestampResponseRejection.INVALID_ACCURACY)
                }
                value
            } else {
                0L
            }
        val milliseconds = subsecond(fields.getOrNull(index), 0uL)
        if (milliseconds != 0) {
            index++
        }
        val microseconds = subsecond(fields.getOrNull(index), 1uL)
        if (microseconds != 0) {
            index++
        }
        if (index != fields.size) {
            rejectResponse(TimestampResponseRejection.INVALID_ACCURACY)
        }
        return TimestampAccuracy(seconds, milliseconds, microseconds)
    }

    private fun subsecond(element: Asn1Element?, number: ULong): Int {
        val tag = ResponseDer.context(number, isConstructed = false)
        if (element == null || element.tag != tag) return 0
        val value =
            responseNative(TimestampResponseRejection.INVALID_ACCURACY) {
                element.asPrimitive().decodeToInt(tag)
            }
        if (value !in 1..SUBSECOND_MAXIMUM) {
            rejectResponse(TimestampResponseRejection.INVALID_ACCURACY)
        }
        return value
    }
}
