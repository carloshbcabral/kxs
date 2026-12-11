package kotlinxmlsigner.internal.xml

/** Owned parser snapshot; no mutable parser or external DOM is retained or exposed. */
internal data class XmlDocument(val children: List<XmlNode>)

internal sealed interface XmlNode

internal class XmlName(val namespaceUri: String, val localName: String, val prefix: String) {
    val qualifiedName: String
        get() = if (prefix.isEmpty()) localName else "$prefix:$localName"
}

internal data class XmlNamespace(val prefix: String, val uri: String)

internal data class XmlAttribute(val name: XmlName, val value: String)

internal data class XmlElement(
    val name: XmlName,
    val namespaces: List<XmlNamespace>,
    val attributes: List<XmlAttribute>,
    val children: List<XmlNode>,
) : XmlNode

internal data class XmlText(val value: String) : XmlNode

internal data class XmlComment(val value: String) : XmlNode

internal data class XmlInstruction(val target: String, val data: String) : XmlNode
