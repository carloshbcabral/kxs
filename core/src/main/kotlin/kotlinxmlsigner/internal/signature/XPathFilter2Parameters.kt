package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.transform.BoundedXPathRootSelector
import kotlinxmlsigner.internal.transform.OrderedXPathSubtreeFilter
import kotlinxmlsigner.internal.transform.XPathSubtreeClause
import kotlinxmlsigner.internal.transform.XPathSubtreeOperation
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal class XPathFilter2Parameters
private constructor(
    private val entries: List<Entry>,
    private val parameterTree: SignatureTree,
) {
    fun apply(input: XmlNodeSelection, work: XmlSelectionWork): XmlNodeSelection {
        val clauses = ArrayList<XPathSubtreeClause>()
        for (entry in entries) {
            work.selectionVisit()
            val namespaces = parameterTree.snapshot.namespaceContext(entry.key, parameterTree.work)
            val roots =
                BoundedXPathRootSelector.evaluate(
                    expression = entry.expression,
                    snapshot = input.snapshot,
                    namespaces = namespaces,
                    here = entry.key,
                    work = work,
                )
            clauses.add(XPathSubtreeClause(operation = entry.operation, roots = roots))
        }
        return OrderedXPathSubtreeFilter.apply(input, clauses, work)
    }

    private data class Entry(
        val key: XmlNodeKey,
        val expression: String,
        val operation: XPathSubtreeOperation,
    )

    companion object {
        internal const val ALGORITHM = "http://www.w3.org/2002/06/xmldsig-filter2"
        private const val MAX_CLAUSES = 16
        private const val MAX_EXPRESSION_CHARACTERS = 1_024

        fun read(tree: SignatureTree, transform: XmlNodeKey): XPathFilter2Parameters {
            tree.element(transform, "Transform")
            val unsupported = SignatureRejection.UNSUPPORTED_PARAMETERS
            val algorithm = tree.attributes(transform, setOf("Algorithm"), unsupported)["Algorithm"]
            if (algorithm != ALGORITHM) rejectSignature(unsupported)
            val children = tree.elements(transform, unsupported)
            if (children.isEmpty()) rejectSignature(unsupported)
            if (children.size > MAX_CLAUSES) rejectSignature(SignatureRejection.VALUE_LIMIT)
            val entries = children.map { key ->
                tree.element(key = key, localName = "XPath", namespace = ALGORITHM)
                val attributes = tree.attributes(key, setOf("Filter"), unsupported)
                val operation =
                    when (attributes["Filter"]) {
                        "intersect" -> XPathSubtreeOperation.INTERSECT
                        "subtract" -> XPathSubtreeOperation.SUBTRACT
                        "union" -> XPathSubtreeOperation.UNION
                        else -> rejectSignature(unsupported)
                    }
                val expression = tree.text(key = key, maximumCharacters = MAX_EXPRESSION_CHARACTERS)
                if (expression.isBlank()) rejectSignature(unsupported)
                Entry(key = key, expression = expression, operation = operation)
            }
            return XPathFilter2Parameters(entries = snapshotList(entries), parameterTree = tree)
        }
    }
}
