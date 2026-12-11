package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.reference.rejectReference

internal const val SNAPSHOT_XML_URI: String = "http://www.w3.org/XML/1998/namespace"

internal enum class XmlIdValuePolicy {
    EXACT_NCNAME,
    XML_ID,
}

internal data class XmlIdRegistration(
    val namespaceUri: String,
    val localName: String,
    val valuePolicy: XmlIdValuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
)

/** No spelling is implicitly an ID except automatic xml:id when enabled. */
internal class XmlIdPolicy(
    registrations: List<XmlIdRegistration> = emptyList(),
    val isXmlIdProcessing: Boolean = true,
    limits: XmlReferenceLimits = XmlReferenceLimits(),
    checkpoint: () -> Unit = {},
) {
    private val entries: Map<Pair<String, String>, XmlIdValuePolicy>

    init {
        val result = linkedMapOf<Pair<String, String>, XmlIdValuePolicy>()
        var count = 0
        for (entry in registrations) {
            checkpoint()
            if (count >= limits.maxRegistryEntries) rejectReference(XmlReferenceRejection.ID_LIMIT)
            count++
            validate(entry.localName, limits, checkpoint)
            validate(entry.namespaceUri, limits, checkpoint)
            try {
                XmlNames.requireNcName(entry.localName, checkpoint)
            } catch (failure: XmlProcessingException) {
                if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
                rejectReference(XmlReferenceRejection.INVALID_ID_POLICY)
            }
            val isXmlId = entry.namespaceUri == SNAPSHOT_XML_URI && entry.localName == "id"
            if (entry.valuePolicy == XmlIdValuePolicy.XML_ID && !isXmlId) {
                rejectReference(XmlReferenceRejection.INVALID_ID_POLICY)
            }
            val value = if (isXmlId) XmlIdValuePolicy.XML_ID else entry.valuePolicy
            result[entry.namespaceUri to entry.localName] = value
        }
        entries = result.toMap()
    }

    fun valuePolicy(name: XmlName): XmlIdValuePolicy? =
        if (isXmlIdProcessing && name.namespaceUri == SNAPSHOT_XML_URI && name.localName == "id") {
            XmlIdValuePolicy.XML_ID
        } else {
            entries[name.namespaceUri to name.localName]
        }

    private fun validate(value: String, limits: XmlReferenceLimits, checkpoint: () -> Unit) {
        XmlReferenceText.measure(
            text = value,
            maximum = limits.maxIdValueUtf8Bytes,
            limitReason = XmlReferenceRejection.ID_LIMIT,
            invalidReason = XmlReferenceRejection.INVALID_ID_POLICY,
            checkpoint = checkpoint,
        )
    }
}
