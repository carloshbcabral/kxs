package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference

private const val MAX_EXPRESSION_LENGTH = 1_024
private val xmlSpace = charArrayOf(' ', '\t', '\r', '\n')
private const val NCNAME = "[A-Za-z_][A-Za-z0-9_.-]*"
private const val QNAME = "(?:$NCNAME:)?$NCNAME"
private const val SPACE = """[ \t\r\n]*"""
private val positiveAncestor = Regex("ancestor-or-self${SPACE}::${SPACE}($QNAME)")
private val negativeAncestor =
    Regex("""not${SPACE}\(${SPACE}ancestor-or-self${SPACE}::${SPACE}($QNAME)${SPACE}\)""")

/** Evaluates a bounded boolean subset of the XMLDSig XPath transform. */
internal object BoundedBooleanXPathFilter {
    fun apply(
        input: XmlNodeSelection,
        expression: String,
        namespaces: Map<String, String>,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        if (expression.length > MAX_EXPRESSION_LENGTH) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        work.selectionVisits(expression.length)
        val predicate = expression.trim { it in xmlSpace }
        return when (predicate) {
            "true()" -> input
            "false()" ->
                OrderedXPathSubtreeFilter.apply(
                    input = input,
                    clauses =
                        listOf(XPathSubtreeClause(XPathSubtreeOperation.INTERSECT, emptyList())),
                    work = work,
                )
            else ->
                applyAncestor(
                    input = input,
                    predicate = predicate,
                    namespaces = namespaces,
                    work = work,
                )
        }
    }

    private fun applyAncestor(
        input: XmlNodeSelection,
        predicate: String,
        namespaces: Map<String, String>,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        val positive = positiveAncestor.matchEntire(predicate)
        val match =
            positive
                ?: negativeAncestor.matchEntire(predicate)
                ?: rejectReference(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)
        val roots =
            BoundedXPathRootSelector.evaluate(
                expression = "//${match.groupValues[1]}",
                snapshot = input.snapshot,
                namespaces = namespaces,
                here = null,
                work = work,
            )
        val operation =
            if (positive != null) {
                XPathSubtreeOperation.INTERSECT
            } else {
                XPathSubtreeOperation.SUBTRACT
            }
        return OrderedXPathSubtreeFilter.apply(
            input = input,
            clauses = listOf(XPathSubtreeClause(operation, roots)),
            work = work,
        )
    }
}
