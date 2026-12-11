package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference

/** Whole-source claims are indexed exactly once per physical recognized attribute. */
internal class XmlIdIndex
private constructor(
    private val entries: Map<String, XmlNodeKey>,
    val claimCount: Int,
) {
    fun find(value: String): XmlNodeKey? = entries[value]

    companion object {
        fun build(
            records: List<XmlSnapshotNode>,
            policy: XmlIdPolicy,
            work: XmlSelectionWork,
        ): XmlIdIndex {
            val limits = work.limits
            val checkpoint = work.checkpoint
            val entries = linkedMapOf<String, XmlNodeKey>()
            var claims = 0
            val frame = work.frame
            for (record in records) {
                frame?.tree()
                checkpoint()
                val element = record.node
                if (element !is XmlElement) continue
                for (attribute in element.attributes) {
                    checkpoint()
                    if (policy.valuePolicy(attribute.name) == null) continue
                    if (claims >= limits.maxIdClaims) {
                        rejectReference(XmlReferenceRejection.ID_LIMIT)
                    }
                    claims++
                    validate(attribute.value, limits, checkpoint)
                    if (entries.put(attribute.value, record.key) != null) {
                        rejectReference(XmlReferenceRejection.DUPLICATE_ID)
                    }
                    work.acceptedIdClaim()
                }
            }
            return XmlIdIndex(entries.toMap(), claims)
        }

        fun normalize(
            value: String,
            policy: XmlIdValuePolicy,
            limits: XmlReferenceLimits,
            checkpoint: () -> Unit,
        ): String {
            val result =
                if (policy == XmlIdValuePolicy.XML_ID) {
                    collapseXmlIdSpaces(value, checkpoint)
                } else {
                    value
                }
            validate(result, limits, checkpoint)
            return result
        }

        private fun validate(value: String, limits: XmlReferenceLimits, checkpoint: () -> Unit) {
            XmlReferenceText.measure(
                text = value,
                maximum = limits.maxIdValueUtf8Bytes,
                limitReason = XmlReferenceRejection.ID_LIMIT,
                invalidReason = XmlReferenceRejection.INVALID_ID,
                checkpoint = checkpoint,
            )
            try {
                XmlNames.requireNcName(value, checkpoint)
            } catch (failure: XmlProcessingException) {
                if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
                rejectReference(XmlReferenceRejection.INVALID_ID)
            }
        }

        fun collapseXmlIdSpaces(value: String, checkpoint: () -> Unit): String = buildString {
            var hasPendingSpace = false
            for (character in value) {
                checkpoint()
                if (character == ' ') {
                    hasPendingSpace = isNotEmpty()
                } else {
                    if (hasPendingSpace) append(' ')
                    append(character)
                    hasPendingSpace = false
                }
            }
        }
    }
}
