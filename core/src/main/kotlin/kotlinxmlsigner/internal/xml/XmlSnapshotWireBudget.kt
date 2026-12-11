package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText

/** Logical UTF-8 lower-bound accounting for the internal builder factory, before owned copies. */
internal class XmlSnapshotWireBudget(maximum: Int, private val checkpoint: () -> Unit) {
    private var remaining: Int = maximum

    fun consume(node: XmlNode) {
        when (node) {
            is XmlElement -> {
                name(node.name)
                for (attribute in node.attributes) {
                    name(attribute.name)
                    text(attribute.value)
                }
                for (namespace in node.namespaces) {
                    text(namespace.prefix)
                    text(namespace.uri)
                }
            }
            is XmlText -> {
                text(node.value)
            }
            is XmlComment -> {
                text(node.value)
            }
            is XmlInstruction -> {
                text(node.target)
                text(node.data)
            }
        }
    }

    private fun name(name: XmlName) {
        text(name.prefix)
        text(name.localName)
    }

    private fun text(value: String) {
        try {
            remaining -=
                XmlReferenceText.measure(
                    text = value,
                    maximum = remaining,
                    limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
                    invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
                    checkpoint = checkpoint,
                )
        } catch (failure: XmlReferenceException) {
            if (failure.reason == XmlReferenceRejection.REFERENCE_LIMIT) {
                throw XmlProcessingException(XmlRejection.INPUT_LIMIT)
            }
            throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
        }
    }
}
