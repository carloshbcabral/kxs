package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.TagClass

internal object RequestOptionalFields {
    internal data class Values(
        val policy: String?,
        val nonce: ByteArray?,
        val isCertificateRequested: Boolean,
    )

    fun read(
        elements: List<Asn1Element>,
        limits: TimestampRequestLimits,
        checkpoint: () -> Unit,
    ): Values {
        var index = 0
        var policy: String? = null
        var nonce: ByteArray? = null
        var isCertificateRequested = false
        if (elements.getOrNull(index)?.tag == Asn1Element.Tag.OID) {
            checkpoint()
            policy = RequestFieldValues.policy(elements[index], limits)
            index++
        }
        if (elements.getOrNull(index)?.tag == Asn1Element.Tag.INT) {
            checkpoint()
            nonce = RequestFieldValues.nonce(elements[index], limits)
            index++
        }
        if (elements.getOrNull(index)?.tag == Asn1Element.Tag.BOOL) {
            checkpoint()
            isCertificateRequested = RequestFieldValues.certificate(elements[index])
            index++
        }
        if (index != elements.size) {
            checkpoint()
            val remaining = elements[index]
            if (index == elements.lastIndex && remaining.tag == extensionTag()) {
                rejectRequest(TimestampRequestRejection.UNSUPPORTED_EXTENSIONS)
            }
            rejectRequest(TimestampRequestRejection.INVALID_REQUEST)
        }
        return Values(policy, nonce, isCertificateRequested)
    }

    private fun extensionTag(): Asn1Element.Tag =
        Asn1Element.Tag(
            tagValue = 0uL,
            constructed = true,
            tagClass = TagClass.CONTEXT_SPECIFIC,
        )
}
