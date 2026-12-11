package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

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
        remaining -=
            measureXmlUtf8Bytes(
                text = value,
                maximum = remaining,
                checkpoint = checkpoint,
                rejectLimit = { throw XmlProcessingException(XmlRejection.INPUT_LIMIT) },
                rejectMalformed = { throw XmlProcessingException(XmlRejection.INVALID_CHARACTER) },
            )
    }
}
