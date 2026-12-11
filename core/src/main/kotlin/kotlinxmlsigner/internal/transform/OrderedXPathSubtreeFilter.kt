package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xml.XmlAtomKey
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal enum class XPathSubtreeOperation {
    INTERSECT,
    SUBTRACT,
    UNION,
}

internal data class XPathSubtreeClause(
    val operation: XPathSubtreeOperation,
    val roots: List<XmlNodeKey>,
)

/** Applies the element and document root subset of XPath Filter 2 after expression evaluation. */
internal object OrderedXPathSubtreeFilter {
    fun apply(
        input: XmlNodeSelection,
        clauses: List<XPathSubtreeClause>,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        if (clauses.isEmpty()) rejectReference(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)
        val snapshot = input.snapshot
        if (
            snapshot.nodeCount > work.limits.maxSelectionAtoms ||
                clauses.size > work.limits.maxRegistryEntries
        ) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        work.selectionVisits(snapshot.nodeCount)
        val admitted = BooleanArray(snapshot.nodeCount) { true }
        val boundaries = IntArray(snapshot.nodeCount)
        for (clause in clauses) {
            work.selectionVisits(snapshot.nodeCount)
            boundaries.fill(0)
            addBoundaries(
                snapshot = snapshot,
                roots = clause.roots,
                boundaries = boundaries,
                work = work,
            )
            combine(
                admitted = admitted,
                boundaries = boundaries,
                operation = clause.operation,
                work = work,
            )
        }
        return intersectInput(input, admitted, work)
    }

    private fun addBoundaries(
        snapshot: XmlSnapshot,
        roots: List<XmlNodeKey>,
        boundaries: IntArray,
        work: XmlSelectionWork,
    ) {
        work.selectionVisits(roots.size)
        for (root in roots) {
            work.selectionVisit()
            val record = snapshot.record(root)
            if (root != snapshot.documentKey) snapshot.element(root)
            boundaries[root.ordinal]++
            val end = record.subtreeEndExclusive
            if (end < boundaries.size) boundaries[end]--
        }
    }

    private fun combine(
        admitted: BooleanArray,
        boundaries: IntArray,
        operation: XPathSubtreeOperation,
        work: XmlSelectionWork,
    ) {
        var membershipCount = 0
        for (index in admitted.indices) {
            work.selectionVisit()
            membershipCount += boundaries[index]
            val isSelected = membershipCount > 0
            admitted[index] =
                when (operation) {
                    XPathSubtreeOperation.INTERSECT -> admitted[index] && isSelected
                    XPathSubtreeOperation.SUBTRACT -> admitted[index] && !isSelected
                    XPathSubtreeOperation.UNION -> admitted[index] || isSelected
                }
        }
    }

    private fun intersectInput(
        input: XmlNodeSelection,
        admitted: BooleanArray,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        val snapshot = input.snapshot
        val output =
            XmlNodeSelection.Builder(
                snapshot = snapshot,
                work = work,
                areCommentsEligible = input.areCommentsEligible,
                referenceForm = input.referenceForm,
            )
        for (index in admitted.indices) {
            work.selectionVisit()
            if (!admitted[index]) continue
            val record = snapshot.recordAtOrdinal(index)
            includeAdmittedAtom(input = input, output = output, key = record.key, work = work)
            if (record.node is XmlElement) {
                includeAxes(input = input, output = output, element = record.key, work = work)
            }
        }
        return output.build(input.targetKey)
    }

    private fun includeAxes(
        input: XmlNodeSelection,
        output: XmlNodeSelection.Builder,
        element: XmlNodeKey,
        work: XmlSelectionWork,
    ) {
        val snapshot = input.snapshot
        for (attribute in snapshot.element(element).attributes) {
            val key =
                XmlAttributeKey(
                    element = element,
                    namespaceUri = attribute.name.namespaceUri,
                    localName = attribute.name.localName,
                )
            includeAdmittedAtom(input = input, output = output, key = key, work = work)
        }
        for (binding in snapshot.namespaceAxis(element, work)) {
            includeAdmittedAtom(input = input, output = output, key = binding.key, work = work)
        }
    }

    private fun includeAdmittedAtom(
        input: XmlNodeSelection,
        output: XmlNodeSelection.Builder,
        key: XmlAtomKey,
        work: XmlSelectionWork,
    ) {
        if (input.contains(key, work)) output.includeAtom(key)
    }
}
