package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

/** Native-model schema access; all DER and scalar decoding remains in Awesn1. */
internal object NativePathValues {
    private const val OID_BYTES: Int = 128

    fun sequence(
        element: Asn1Element,
        reason: OfflinePathStatus = OfflinePathStatus.INVALID_CERTIFICATE,
    ): List<Asn1Element> {
        if (element.tag != Asn1Element.Tag.SEQUENCE) rejectPath(reason)
        return nativePath(reason) { element.asSequence().children }
    }

    fun oid(element: Asn1Element, reason: OfflinePathStatus): String {
        if (element.tag != Asn1Element.Tag.OID || element.contentLengthLong > OID_BYTES) {
            rejectPath(reason)
        }
        val value =
            nativePath(reason) {
                ObjectIdentifier.decodeFromTlv(element.asPrimitive(), Asn1Element.Tag.OID)
                    .toString()
            }
        if (value.length > OID_BYTES) rejectPath(reason)
        return value
    }

    fun integer(element: Asn1Element, reason: OfflinePathStatus): Asn1Integer {
        if (element.tag != Asn1Element.Tag.INT) rejectPath(reason)
        return nativePath(reason) { element.asPrimitive().decodeToAsn1Integer() }
    }
}

/** Translate expected native schema failures without hiding cancellation or fatal causes. */
internal inline fun <T> nativePath(
    reason: OfflinePathStatus = OfflinePathStatus.INVALID_CERTIFICATE,
    operation: () -> T,
): T =
    try {
        operation()
    } catch (failure: TimestampResponseException) {
        preserveFatal(failure)
        val isLimit =
            failure.reason == TimestampResponseRejection.DEPTH_LIMIT ||
                failure.reason == TimestampResponseRejection.NODE_LIMIT
        rejectPath(if (isLimit) OfflinePathStatus.INPUT_LIMIT else reason)
    } catch (failure: Asn1Exception) {
        preserveFatal(failure)
        rejectPath(reason)
    } catch (failure: IllegalArgumentException) {
        preserveFatal(failure)
        rejectPath(reason)
    }
