package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode

/** Separates the input namespace axis from bindings actually rendered by output ancestors. */
internal object CanonicalNamespaceOutput {
    fun prefixes(
        document: XmlDocument,
        supplied: Set<String>?,
        checkpoint: () -> Unit,
    ): Set<String>? {
        if (supplied == null) return null
        val result = HashSet<String>()
        if ("#default" in supplied) result.add("")
        val pending = ArrayDeque<Iterator<XmlNode>>()
        pending.addLast(document.children.iterator())
        while (pending.isNotEmpty()) {
            checkpoint()
            val children = pending.last()
            if (!children.hasNext()) {
                pending.removeLast()
            } else {
                val node = children.next()
                if (node is XmlElement) {
                    collectPrefixes(
                        element = node,
                        supplied = supplied,
                        result = result,
                        checkpoint = checkpoint,
                    )
                    pending.addLast(node.children.iterator())
                }
            }
        }
        return result.toSet()
    }

    private fun collectPrefixes(
        element: XmlElement,
        supplied: Set<String>,
        result: MutableSet<String>,
        checkpoint: () -> Unit,
    ) {
        for (declaration in element.namespaces) {
            checkpoint()
            val prefix = declaration.prefix
            if (prefix.isNotEmpty() && prefix in supplied) result.add(prefix)
        }
    }

    fun select(
        element: XmlElement,
        inScope: Map<String, String>,
        rendered: Map<String, String>,
        inclusivePrefixes: Set<String>?,
        checkpoint: () -> Unit,
    ): List<XmlNamespace> {
        if (inclusivePrefixes == null) return element.namespaces
        val utilized = HashSet<String>()
        utilized.add(element.name.prefix)
        for (attribute in element.attributes) {
            checkpoint()
            if (attribute.name.prefix.isNotEmpty()) utilized.add(attribute.name.prefix)
        }
        val selected = ArrayList<XmlNamespace>()
        for ((prefix, uri) in inScope) {
            checkpoint()
            val isUtilized = prefix in utilized || prefix in inclusivePrefixes
            if (prefix != "xml" && isUtilized && rendered[prefix].orEmpty() != uri) {
                selected.add(XmlNamespace(prefix, uri))
            }
        }
        return selected
    }

    fun rendered(
        parent: Map<String, String>,
        declarations: List<XmlNamespace>,
        checkpoint: () -> Unit,
    ): Map<String, String> {
        if (declarations.isEmpty()) return parent
        val result = parent.toMutableMap()
        for (declaration in declarations) {
            checkpoint()
            result[declaration.prefix] = declaration.uri
        }
        return result.toMap()
    }
}
