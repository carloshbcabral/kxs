package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MAX_EXPRESSION_LENGTH = 1_024
private const val MAX_PATH_STEPS = 16
private const val MAX_UNION_PATHS = 8
private val xmlSpace = charArrayOf(' ', '\t', '\r', '\n')
private val ncName = Regex("[A-Za-z_][A-Za-z0-9_.-]*")
private val nearestAncestor = Regex("""here\(\)/ancestor::([A-Za-z0-9_:.*-]+)\[1\]""")

/** Evaluates a bounded subset of XPath 1.0 returning document or element roots. */
internal object BoundedXPathRootSelector {
    fun evaluate(
        expression: String,
        snapshot: XmlSnapshot,
        namespaces: Map<String, String>,
        here: XmlNodeKey?,
        work: XmlSelectionWork,
    ): List<XmlNodeKey> {
        if (expression.length > MAX_EXPRESSION_LENGTH) selectionLimit()
        work.selectionVisits(expression.length)
        val paths = expression.split('|')
        if (paths.size > MAX_UNION_PATHS) selectionLimit()
        val result = LinkedHashSet<XmlNodeKey>()
        for (path in paths) {
            work.selectionVisit()
            val selected =
                evaluatePath(
                    expression = path.trim { it in xmlSpace },
                    snapshot = snapshot,
                    namespaces = namespaces,
                    here = here,
                    work = work,
                )
            for (root in selected) addRoot(result, root, work)
        }
        return result.toList()
    }

    private fun evaluatePath(
        expression: String,
        snapshot: XmlSnapshot,
        namespaces: Map<String, String>,
        here: XmlNodeKey?,
        work: XmlSelectionWork,
    ): List<XmlNodeKey> {
        val ancestor = nearestAncestor.matchEntire(expression)
        if (ancestor != null) {
            val origin = here ?: invalidExpression()
            val name = elementTest(ancestor.groupValues[1], namespaces)
            return firstAncestor(snapshot = snapshot, here = origin, name = name, work = work)
                ?.let(::listOf)
                .orEmpty()
        }
        var current = listOf(snapshot.documentKey)
        val steps =
            if (expression == "/") emptyList() else readAbsolutePath(expression, namespaces, work)
        for (step in steps) {
            val next = LinkedHashSet<XmlNodeKey>()
            for (root in current) {
                collect(snapshot = snapshot, root = root, step = step, target = next, work = work)
            }
            current = next.toList()
        }
        return current
    }

    private fun readAbsolutePath(
        text: String,
        namespaces: Map<String, String>,
        work: XmlSelectionWork,
    ): List<ElementStep> {
        if (!text.startsWith('/')) invalidExpression()
        val result = ArrayList<ElementStep>()
        var index = 0
        while (index < text.length) {
            work.selectionVisit()
            if (result.size == MAX_PATH_STEPS) selectionLimit()
            val isDescendant = text.startsWith("//", index)
            val start = index + if (isDescendant) 2 else 1
            val end = text.indexOf('/', startIndex = start).let { if (it < 0) text.length else it }
            val name = text.substring(startIndex = start, endIndex = end).trim { it in xmlSpace }
            result.add(ElementStep(isDescendant, elementTest(name, namespaces)))
            index = end
        }
        return result
    }

    private fun elementTest(name: String, namespaces: Map<String, String>): ElementTest {
        if (name == "*") return ElementTest(namespace = null, local = null)
        val separator = name.indexOf(':')
        return if (separator < 0) {
            if (!ncName.matches(name)) invalidExpression()
            ElementTest(namespace = "", local = name)
        } else {
            val prefix = name.substring(startIndex = 0, endIndex = separator)
            val local = name.substring(separator + 1)
            if (!ncName.matches(prefix) || (local != "*" && !ncName.matches(local))) {
                invalidExpression()
            }
            val namespace = namespaces[prefix]?.takeIf(String::isNotEmpty) ?: invalidExpression()
            ElementTest(namespace = namespace, local = local.takeUnless { it == "*" })
        }
    }

    private fun collect(
        snapshot: XmlSnapshot,
        root: XmlNodeKey,
        step: ElementStep,
        target: MutableSet<XmlNodeKey>,
        work: XmlSelectionWork,
    ) {
        val last = snapshot.record(root).subtreeEndExclusive
        var ordinal = root.ordinal + 1
        while (ordinal < last) {
            work.selectionVisit()
            val record = snapshot.recordAtOrdinal(ordinal)
            val node = record.node
            if (node is XmlElement && step.test.matches(node)) addRoot(target, record.key, work)
            ordinal = if (step.isDescendant) ordinal + 1 else record.subtreeEndExclusive
        }
    }

    private fun firstAncestor(
        snapshot: XmlSnapshot,
        here: XmlNodeKey,
        name: ElementTest,
        work: XmlSelectionWork,
    ): XmlNodeKey? {
        snapshot.element(here)
        var ancestor = snapshot.record(here).parent
        while (ancestor != null) {
            work.selectionVisit()
            val record = snapshot.record(ancestor)
            val node = record.node
            if (node is XmlElement && name.matches(node)) return ancestor
            ancestor = record.parent
        }
        return null
    }

    private fun addRoot(
        result: MutableSet<XmlNodeKey>,
        root: XmlNodeKey,
        work: XmlSelectionWork,
    ) {
        work.selectionVisit()
        if (root !in result && result.size >= work.limits.maxSelectionAtoms) selectionLimit()
        result.add(root)
    }

    private fun invalidExpression(): Nothing =
        rejectReference(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)

    private fun selectionLimit(): Nothing = rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
}

private data class ElementStep(val isDescendant: Boolean, val test: ElementTest)

private class ElementTest(private val namespace: String?, private val local: String?) {
    fun matches(element: XmlElement): Boolean =
        (namespace == null || namespace == element.name.namespaceUri) &&
            (local == null || local == element.name.localName)
}
