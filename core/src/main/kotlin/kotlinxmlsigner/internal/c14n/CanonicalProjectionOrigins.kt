package kotlinxmlsigner.internal.c14n

import java.util.IdentityHashMap
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot

/**
 * Matches actual output object identity, not equal text or a second inheritance/fixup algorithm.
 */
internal class CanonicalProjectionOrigins(
    private val snapshot: XmlSnapshot,
    private val budget: CanonicalProjectionBudget,
) {
    private val indexes: MutableMap<XmlNodeKey, IdentityHashMap<XmlAttribute, XmlAttributeKey>> =
        HashMap()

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
            val source = index[attribute]
            if (source != null) return source
            current = snapshot.record(current).parent
        }
        return null
    }

    private fun index(element: XmlNodeKey): IdentityHashMap<XmlAttribute, XmlAttributeKey> {
        val attributes = snapshot.element(element).attributes
        budget.event(attributes.size)
        val result = IdentityHashMap<XmlAttribute, XmlAttributeKey>()
        for (attribute in attributes) {
            budget.step()
            result[attribute] =
                XmlAttributeKey(
                    element = element,
                    namespaceUri = attribute.name.namespaceUri,
                    localName = attribute.name.localName,
                )
        }
        indexes[element] = result
        return result
    }
}
