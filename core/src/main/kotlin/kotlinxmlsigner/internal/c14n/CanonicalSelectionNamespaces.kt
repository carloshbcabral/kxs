package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlSnapshotNode

/** Keeps source axes, selected ancestor axes, visibility and rendered bindings independent. */
internal class CanonicalSelectionNamespaces(
    private val selection: XmlNodeSelection,
    private val options: CanonicalSelectionOptions,
    private val work: XmlSelectionWork,
) {
    fun axis(record: XmlSnapshotNode): Map<String, String> {
        val selected = LinkedHashMap<String, String>()
        for (binding in selection.snapshot.namespaceAxis(element = record.key, work = work)) {
            work.namespaceVisits()
            if (selection.contains(atom = binding.key, work = work)) {
                selected[binding.key.prefix] = binding.uri
            }
        }
        return selected
    }

    fun visible(record: XmlSnapshotNode, attributes: List<XmlAttribute>): Set<String> {
        val result = HashSet<String>()
        work.namespaceVisits()
        result.add(selection.snapshot.element(record.key).name.prefix)
        for (attribute in attributes) {
            work.namespaceVisits()
            if (attribute.name.prefix.isNotEmpty()) result.add(attribute.name.prefix)
        }
        return result
    }

    fun declarations(
        current: CanonicalSelectionFrame,
        ancestors: ArrayDeque<CanonicalSelectionFrame>,
        isIncluded: Boolean,
    ): List<XmlNamespace> {
        val result = ArrayList<XmlNamespace>()
        for ((prefix, uri) in current.selectedNamespaces) {
            work.namespaceVisits()
            if (
                prefix != "xml" &&
                    render(
                        prefix = prefix,
                        uri = uri,
                        current = current,
                        ancestors = ancestors,
                        isIncluded = isIncluded,
                    )
            ) {
                result.add(XmlNamespace(prefix = prefix, uri = uri))
            }
        }
        if (resetDefault(current = current, ancestors = ancestors, isIncluded = isIncluded)) {
            work.namespaceVisits()
            result.add(XmlNamespace(prefix = "", uri = ""))
        }
        work.namespaceVisits(result.size)
        return result.sortedWith(CanonicalNamespaces.namespaceOrder { work.namespaceVisits() })
    }

    private fun render(
        prefix: String,
        uri: String,
        current: CanonicalSelectionFrame,
        ancestors: ArrayDeque<CanonicalSelectionFrame>,
        isIncluded: Boolean,
    ): Boolean {
        return if (isInclusive(prefix)) {
            ancestors.lastOrNull()?.run { selectedNamespaces[prefix] } != uri
        } else if (!isIncluded || prefix !in current.visiblePrefixes) {
            false
        } else {
            !wasRendered(prefix = prefix, ancestors = ancestors) ||
                nearestVisible(prefix = prefix, ancestors = ancestors)?.run {
                    selectedNamespaces[prefix]
                } != uri
        }
    }

    private fun resetDefault(
        current: CanonicalSelectionFrame,
        ancestors: ArrayDeque<CanonicalSelectionFrame>,
        isIncluded: Boolean,
    ): Boolean {
        if (!isIncluded || "" in current.selectedNamespaces) return false
        val ancestor =
            if (isInclusive("")) {
                ancestors.lastOrNull()
            } else if ("" in current.visiblePrefixes) {
                nearestVisible(prefix = "", ancestors = ancestors)
            } else {
                null
            }
        return ancestor?.run { "" in selectedNamespaces } == true
    }

    private fun isInclusive(prefix: String): Boolean {
        val supplied = options.inclusiveNamespacePrefixes ?: return true
        work.namespaceVisits()
        return prefix.ifEmpty { "#default" } in supplied
    }

    private fun nearestVisible(
        prefix: String,
        ancestors: ArrayDeque<CanonicalSelectionFrame>,
    ): CanonicalSelectionFrame? {
        for (index in ancestors.lastIndex downTo 0) {
            work.namespaceVisits()
            val ancestor = ancestors[index]
            if (prefix in ancestor.visiblePrefixes) return ancestor
        }
        return null
    }

    private fun wasRendered(
        prefix: String,
        ancestors: ArrayDeque<CanonicalSelectionFrame>,
    ): Boolean {
        for (index in ancestors.lastIndex downTo 0) {
            work.namespaceVisits()
            if (prefix in ancestors[index].renderedNamespaces) return true
        }
        return false
    }
}

/** Only included elements enter the output-ancestor stack; axis-only output never changes it. */
internal data class CanonicalSelectionFrame(
    val record: XmlSnapshotNode,
    val selectedNamespaces: Map<String, String>,
    val visiblePrefixes: Set<String>,
) {
    val renderedNamespaces: MutableSet<String> = HashSet()
}
