package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNamespaceBindings
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork

/**
 * Builds a transient serialization view without mutating or reparsing the owned source tree.
 * Inherited IDs in inclusive1.0 output are serialization context, never new source identities.
 */
internal object XmlSubtree {
    private const val XML_NAMESPACE: String = "http://www.w3.org/XML/1998/namespace"

    fun select(
        document: XmlDocument,
        path: List<Int>,
        isExclusive: Boolean,
        version: CanonicalXmlVersion = CanonicalXmlVersion.XML_1_0,
        checkpoint: () -> Unit,
    ): XmlDocument =
        select(
            document = document,
            path = path,
            isExclusive = isExclusive,
            version = version,
            work = XmlTraversalWork(checkpoint),
        )

    fun select(
        document: XmlDocument,
        path: List<Int>,
        isExclusive: Boolean,
        version: CanonicalXmlVersion,
        work: XmlTraversalWork,
    ): XmlDocument {
        val checkpoint = work.checkpoint
        var element = child(document.children, ordinal = 0, work)
        var namespaces = mapOf("xml" to XML_NAMESPACE, "" to "")
        var inherited = emptyMap<String, XmlAttribute>()
        val omittedBases = ArrayList<String>()
        for (ordinal in path) {
            checkpoint()
            namespaces = XmlNamespaceBindings.context(element.namespaces, namespaces, checkpoint)
            inherited = inherit(element.attributes, inherited, checkpoint)
            if (!isExclusive && version == CanonicalXmlVersion.XML_1_1) {
                element.attributes.forEach { attribute ->
                    checkpoint()
                    if (isBase(attribute)) omittedBases.add(attribute.value)
                }
            }
            element = child(element.children, ordinal, work)
        }
        val context = XmlNamespaceBindings.context(element.namespaces, namespaces, checkpoint)
        val attributes =
            if (isExclusive) {
                element.attributes
            } else {
                apexAttributes(
                    own = element.attributes,
                    inherited = inherited,
                    version = version,
                    omittedBases = omittedBases,
                    checkpoint = checkpoint,
                )
            }
        val apex =
            XmlElement(
                name = element.name,
                namespaces = context.map { (prefix, uri) -> XmlNamespace(prefix, uri) },
                attributes = attributes,
                children = element.children,
            )
        return XmlDocument(listOf(apex))
    }

    private fun child(
        nodes: List<XmlNode>,
        ordinal: Int,
        work: XmlTraversalWork,
    ): XmlElement {
        if (ordinal < 0) throw XmlProcessingException(XmlRejection.INVALID_ELEMENT_PATH)
        var remaining = ordinal
        for (node in nodes) {
            work.frame?.tree()
            work.checkpoint()
            if (node is XmlElement) {
                if (remaining == 0) return node
                remaining -= 1
            }
        }
        throw XmlProcessingException(XmlRejection.ELEMENT_NOT_FOUND)
    }

    private fun inherit(
        attributes: List<XmlAttribute>,
        parent: Map<String, XmlAttribute>,
        checkpoint: () -> Unit,
    ): Map<String, XmlAttribute> {
        val result = parent.toMutableMap()
        for (attribute in attributes) {
            checkpoint()
            if (attribute.name.namespaceUri == XML_NAMESPACE) {
                result[attribute.name.localName] = attribute
            }
        }
        return result.toMap()
    }

    private fun apexAttributes(
        own: List<XmlAttribute>,
        inherited: Map<String, XmlAttribute>,
        version: CanonicalXmlVersion,
        omittedBases: List<String>,
        checkpoint: () -> Unit,
    ): List<XmlAttribute> {
        val names = HashSet<String>()
        for (attribute in own) {
            checkpoint()
            if (attribute.name.namespaceUri == XML_NAMESPACE) names.add(attribute.name.localName)
        }
        val result = fixedBaseAttributes(own, omittedBases, checkpoint).toMutableList()
        for ((name, attribute) in inherited) {
            checkpoint()
            val isInheritable =
                version == CanonicalXmlVersion.XML_1_0 || name == "lang" || name == "space"
            if (name !in names && isInheritable) result.add(attribute)
        }
        return result.toList()
    }

    private fun fixedBaseAttributes(
        own: List<XmlAttribute>,
        omittedBases: List<String>,
        checkpoint: () -> Unit,
    ): List<XmlAttribute> {
        if (omittedBases.isEmpty()) return own
        val ownBase = own.firstOrNull(::isBase)
        val fixed = CanonicalXmlBase.fixup(omittedBases, ownBase?.value, checkpoint)
        val result = own.filterNot(::isBase).toMutableList()
        if (fixed.isNotEmpty()) {
            result.add(
                XmlAttribute(
                    XmlName(namespaceUri = XML_NAMESPACE, localName = "base", prefix = "xml"),
                    fixed,
                ),
            )
        }
        return result.toList()
    }

    private fun isBase(attribute: XmlAttribute): Boolean =
        attribute.name.namespaceUri == XML_NAMESPACE && attribute.name.localName == "base"
}
