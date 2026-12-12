package kotlinxmlsigner.internal.transform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.assertReferenceFailure
import kotlinxmlsigner.internal.reference.referenceWork
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal class BoundedXPathRootTest {
    private val namespace = "urn:p"
    private val bindings = mapOf("q" to namespace, "empty" to "")
    private val source =
        "<r xmlns:p='$namespace'>x<p:a><b><p:a><c/></p:a></b></p:a><!--m--><a/><p:b/></r>"
    private val snapshot = XmlSnapshot.prepare(xml = source, work = referenceWork())
    private val outer = snapshot.elementAtPath(listOf(0)) {}
    private val nested = snapshot.elementAtPath(listOf(0, 0, 0)) {}
    private val plain = snapshot.elementAtPath(listOf(1)) {}
    private val last = snapshot.elementAtPath(listOf(2)) {}
    private val invalid = XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT
    private val limited = XmlReferenceRejection.SELECTION_LIMIT

    @Test
    fun selectsAxesAndExpandedNames() {
        assertEquals(expected = listOf(snapshot.documentKey), actual = select(" / "))
        assertEquals(expected = listOf(outer, plain, last), actual = select("/r/*"))
        assertEquals(expected = listOf(outer, last), actual = select("/ r / q:* "))
        assertEquals(expected = listOf(plain), actual = select("//a"))
        assertEquals(expected = listOf(outer, nested), actual = select("/r//q:a"))
        assertEquals(expected = listOf(nested), actual = select("//b/q:a"))
        assertEquals(expected = emptyList(), actual = select("/r/b"))
    }

    @Test
    fun deduplicatesUnionInOrder() {
        val expression = "//a | //q:a | /r/q:a"
        assertEquals(expected = listOf(plain, outer, nested), actual = select(expression))
        val exact = XmlReferenceLimits(maxSelectionAtoms = 3)
        assertEquals(
            expected = listOf(plain, outer, nested),
            actual = select(expression, limits = exact),
        )
        assertReferenceFailure(limited) {
            select(expression, limits = exact.copy(maxSelectionAtoms = 2))
        }
        assertReferenceFailure(limited) {
            select("//q:a", limits = XmlReferenceLimits(maxSelectionAtoms = 1))
        }
    }

    @Test
    fun matchesNearestAncestor() {
        val leaf = snapshot.elementAtPath(listOf(0, 0, 0, 0)) {}
        val expression = "here()/ancestor::q:a[1]"
        assertEquals(expected = listOf(nested), actual = select(expression, leaf))
        assertEquals(expected = listOf(outer), actual = select(expression, nested))
        assertEquals(expected = emptyList(), actual = select(expression, outer))
        assertReferenceFailure(invalid) { select(expression) }
        val foreign = XmlSnapshot.prepare(xml = source, work = referenceWork())
        assertReferenceFailure(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
            select(expression, foreign.rootKey)
        }
    }

    @Test
    fun refusesUnsupportedGrammar() {
        val invalidExpressions =
            listOf(
                "",
                "r",
                "/r/",
                "///r",
                "/9bad",
                "/:a",
                "/9bad:a",
                "/q:",
                "/q:bad:name",
                "/missing:a",
                "/empty:*",
                "/r[1]",
                "/r/@attr",
                "/r|",
                "here()/ancestor::r[2]",
            )
        for (expression in invalidExpressions) {
            assertReferenceFailure(invalid) { select(expression) }
        }
    }

    @Test
    fun enforcesIndependentBounds() {
        val maximumLength = 1_024
        val maximumSteps = 16
        val maximumPaths = 8
        val padded = "/r".padEnd(maximumLength)
        val steps = "/*".repeat(maximumSteps)
        val paths = List(maximumPaths) { "/r" }.joinToString("|")
        assertEquals(expected = listOf(snapshot.rootKey), actual = select(padded))
        assertEquals(expected = emptyList(), actual = select(steps))
        assertEquals(expected = listOf(snapshot.rootKey), actual = select(paths))
        assertReferenceFailure(limited) { select("$padded ") }
        assertReferenceFailure(limited) { select("$steps/*") }
        assertReferenceFailure(limited) { select("$paths|/r") }
    }

    @Test
    fun billsSourcePathAndRoot() {
        // One character, one path, one insertion.
        val exact = XmlReferenceLimits(maxSelectionVisits = 3)
        assertEquals(expected = listOf(snapshot.documentKey), actual = select("/", limits = exact))
        assertReferenceFailure(limited) { select("/", limits = exact.copy(maxSelectionVisits = 2)) }
    }

    private fun select(
        expression: String,
        here: XmlNodeKey? = null,
        limits: XmlReferenceLimits = XmlReferenceLimits(),
    ): List<XmlNodeKey> =
        BoundedXPathRootSelector.evaluate(
            expression = expression,
            snapshot = snapshot,
            namespaces = bindings,
            here = here,
            work = referenceWork(limits),
        )
}
