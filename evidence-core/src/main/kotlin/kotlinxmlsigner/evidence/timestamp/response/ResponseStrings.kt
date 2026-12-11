package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String

internal object ResponseStrings {
    fun read(element: Asn1Element, tag: Asn1Element.Tag): String =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            val value = Asn1String.decodeFromTlv(element.asPrimitive(), tag)
            if (value.isValid != true) {
                rejectResponse(TimestampResponseRejection.INVALID_DER)
            }
            value.value
        }

    fun validate(element: Asn1Element) {
        responseNative(TimestampResponseRejection.INVALID_DER) {
            val value = Asn1String.decodeFromTlv(element.asPrimitive(), element.tag)
            if (value.isValid == false) {
                rejectResponse(TimestampResponseRejection.INVALID_DER)
            }
        }
    }
}
