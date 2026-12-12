package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotView

/**
 * Matches actual output object identity, not equal text or a second inheritance/fixup algorithm.
 */
internal class CanonicalProjectionOrigins(
    private val snapshot: XmlSnapshotView,
    private val budget: CanonicalProjectionBudget,
) {
    private val indexes: MutableMap<XmlNodeKey, Map<XmlName, AttributeSource>> = HashMap()

    fun attributes(
        element: XmlNodeKey,
        emitted: List<XmlAttribute>,
    ): List<CanonicalProjectedAttribute> {
        budget.event(emitted.size)
        val result = ArrayList<CanonicalProjectedAttribute>(emitted.size)
        for (attribute in emitted) {
            budget.step()
            budget.text(attribute.value.length)
            val source = findSource(element, attribute)
            result.add(
                CanonicalProjectedAttribute(
                    name = attribute.name,
                    value = attribute.value,
                    origin =
                        when {
                            source == null -> CanonicalProjectionOrigin.CONTEXT_DERIVED
                            source.element == element -> CanonicalProjectionOrigin.SOURCE_ATOM
                            else -> CanonicalProjectionOrigin.CONTEXT_INHERITED
                        },
                    observedSource = source,
                ),
            )
        }
        return snapshotList(result)
    }

    private fun findSource(element: XmlNodeKey, attribute: XmlAttribute): XmlAttributeKey? {
        var current: XmlNodeKey? = element
        while (current != null && current != snapshot.documentKey) {
            budget.step()
            val index = indexes[current] ?: index(current)
            val source = index[attribute.name]?.keyFor(attribute)
            if (source != null) return source
            current = snapshot.record(current).parent
        }
        return null
    }

    // Each normalized element has unique expanded names. A name hit alone cannot prove origin.
    private class AttributeSource(element: XmlNodeKey, private val attribute: XmlAttribute) {
        private val key =
            XmlAttributeKey(
                element = element,
                namespaceUri = attribute.name.namespaceUri,
                localName = attribute.name.localName,
            )

        fun keyFor(candidate: XmlAttribute): XmlAttributeKey? =
            if (attribute === candidate) key else null
    }

    private fun index(element: XmlNodeKey): Map<XmlName, AttributeSource> {
        val attributes = snapshot.element(element).attributes
        budget.event(attributes.size)
        val result = HashMap<XmlName, AttributeSource>()
        for (attribute in attributes) {
            budget.step()
            result[attribute.name] = AttributeSource(element, attribute)
        }
        indexes[element] = result
        return result
    }
}
