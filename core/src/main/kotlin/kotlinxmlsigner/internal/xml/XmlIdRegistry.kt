package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

internal const val SNAPSHOT_XML_URI: String = "http://www.w3.org/XML/1998/namespace"

internal data class XmlIdRegistration(
    val namespaceUri: String,
    val localName: String,
    val valuePolicy: XmlIdValuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
)

/** No spelling is implicitly an ID except automatic xml:id when enabled. */
internal class XmlIdRegistry(
    registrations: List<XmlIdRegistration>,
    private val isXmlIdProcessing: Boolean,
    limits: XmlIdConstraints,
    checkpoint: () -> Unit,
) {
    private val entries: Map<Pair<String, String>, XmlIdValuePolicy>

    init {
        val result = linkedMapOf<Pair<String, String>, XmlIdValuePolicy>()
        var count = 0
        for (entry in registrations) {
            checkpoint()
            if (count >= limits.maxRegistryEntries) limits.rejectIdLimit()
            count++
            validate(entry.localName, limits, checkpoint)
            validate(entry.namespaceUri, limits, checkpoint)
            try {
                XmlNames.requireNcName(entry.localName, checkpoint)
            } catch (failure: XmlProcessingException) {
                if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
                limits.rejectInvalidIdPolicy()
            }
            val isXmlId = entry.namespaceUri == SNAPSHOT_XML_URI && entry.localName == "id"
            if (entry.valuePolicy == XmlIdValuePolicy.XML_ID && !isXmlId) {
                limits.rejectInvalidIdPolicy()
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

    private fun validate(value: String, limits: XmlIdConstraints, checkpoint: () -> Unit) {
        measureXmlUtf8Bytes(
            text = value,
            maximum = limits.maxIdValueUtf8Bytes,
            checkpoint = checkpoint,
            rejectLimit = limits::rejectIdLimit,
            rejectMalformed = limits::rejectInvalidIdPolicy,
        )
    }
}
