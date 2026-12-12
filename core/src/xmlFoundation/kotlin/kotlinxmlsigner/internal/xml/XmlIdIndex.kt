package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

internal enum class XmlIdValuePolicy {
    EXACT_NCNAME,
    XML_ID,
}

internal interface XmlIdConstraints {
    val maxIdValueUtf8Bytes: Int
    val maxIdClaims: Int
    val maxRegistryEntries: Int

    fun rejectIdLimit(): Nothing

    fun rejectInvalidId(): Nothing

    fun rejectInvalidIdPolicy(): Nothing

    fun rejectDuplicateId(): Nothing
}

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
            registry: XmlIdRegistry,
            work: XmlSnapshotWork,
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
                    if (registry.valuePolicy(attribute.name) == null) continue
                    if (claims >= limits.maxIdClaims) {
                        limits.rejectIdLimit()
                    }
                    claims++
                    validate(attribute.value, limits, checkpoint)
                    if (entries.put(attribute.value, record.key) != null) {
                        limits.rejectDuplicateId()
                    }
                    work.acceptedIdClaim()
                }
            }
            return XmlIdIndex(entries.toMap(), claims)
        }

        fun normalize(
            value: String,
            policy: XmlIdValuePolicy,
            limits: XmlIdConstraints,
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

        private fun validate(value: String, limits: XmlIdConstraints, checkpoint: () -> Unit) {
            measureXmlUtf8Bytes(
                text = value,
                maximum = limits.maxIdValueUtf8Bytes,
                checkpoint = checkpoint,
                rejectLimit = limits::rejectIdLimit,
                rejectMalformed = limits::rejectInvalidId,
            )
            try {
                XmlNames.requireNcName(value, checkpoint)
            } catch (failure: XmlProcessingException) {
                if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
                limits.rejectInvalidId()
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
