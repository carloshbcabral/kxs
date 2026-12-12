package kotlinxmlsigner.internal.c14n

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.children
import kotlinxmlsigner.internal.xml.elementAtPath
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val GAP_XML = "<r>A<!--gap-->B</r>"
private const val MERGED_XML = "<r>AB</r>"

private fun writerWork() = XmlSelectionWork(XmlReferenceLimits()) {}

private class ProjectionInput(xml: String) {
    val snapshot = XmlSnapshot.prepare(xml = xml, work = writerWork())
    val root = snapshot.rootKey
    val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), XmlPhase.BASE)

    fun observe(
        expected: String,
        target: XmlNodeKey = root,
        subtree: XmlNodeKey = snapshot.documentKey,
        isIncludingComments: Boolean = false,
        limits: CanonicalProjectionLimits = CanonicalProjectionLimits(),
    ): CanonicalProjectionCollector {
        val selection =
            XmlNodeSelection.Builder(snapshot, writerWork()).includeSubtree(subtree).build()
        val bytes = expected.encodeToByteArray()
        val options =
            CanonicalSelectionOptions(
                isIncludingComments = isIncludingComments,
                maxOutputBytes = bytes.size,
            )
        val plain = CanonicalSelectionWriter.write(selection, options, writerWork())
        assertContentEquals(expected = bytes, actual = plain)
        val collector =
            CanonicalProjectionCollector(
                snapshot = snapshot,
                target = target,
                budget = CanonicalProjectionBudget(limits = limits, checkpoint = {}, frame = frame),
            )
        val observed =
            CanonicalSelectionWriter.write(
                selection = selection,
                options = options,
                work = writerWork(),
                projection = collector,
            )
        assertContentEquals(expected = plain, actual = observed)
        return collector
    }
}

/** Actual canonical selections, output bytes and observation. No digest or authorization claim. */
internal class CanonicalProjectionWriterTest {
    @Test
    fun joinsOnlyAcrossOmittedContent() {
        val input = ProjectionInput(GAP_XML)
        val source = input.snapshot.children(input.root) {}
        val collector = input.observe(MERGED_XML)
        val target = assertNotNull(collector.result())
        val text = assertIs<CanonicalProjectedText>(target.children.single())
        assertEquals(expected = "AB", actual = text.value)
        assertEquals(
            expected = listOf(source.first(), source.last()),
            actual = text.observedSources,
        )
        assertTrue(collector.hasNode(source.first()))
        assertFalse(collector.hasNode(source[1]))
        assertTrue(collector.hasNode(source.last()))
        // Two text origins and one projected child, isolated from the writer's work.
        assertEquals(expected = 3L, actual = input.frame.budget.total(XmlCost.TREE))
    }

    @Test
    fun keepsTextAroundRetainedComment() {
        val input = ProjectionInput(GAP_XML)
        val source = input.snapshot.children(input.root) {}
        val collector = input.observe(expected = GAP_XML, isIncludingComments = true)
        val target = assertNotNull(collector.result())
        assertEquals(
            expected =
                listOf(
                    CanonicalProjectedText(value = "A", observedSources = listOf(source.first())),
                    CanonicalProjectedComment(source[1], "gap"),
                    CanonicalProjectedText(value = "B", observedSources = listOf(source.last())),
                ),
            actual = target.children,
        )
        assertTrue(collector.hasNode(source[1]))
        assertEquals(expected = 5L, actual = input.frame.budget.total(XmlCost.TREE))
    }

    @Test
    fun capturesOnlyRequestedBranch() {
        val input =
            ProjectionInput(
                "<r xmlns='urn:r' xmlns:p='urn:p' z='0' xml:lang='en'>" +
                    "<a/>left<!--outside--><?out x?><b xmlns='' k='v'>X<p:c xmlns:p='urn:new'/></b><d/></r>",
            )
        val expected =
            """<r xmlns="urn:r" xmlns:p="urn:p" z="0" xml:lang="en">""" +
                """<a></a>left<!--outside--><?out x?><b xmlns="" k="v">X<p:c xmlns:p="urn:new"></p:c></b><d></d></r>"""
        val snapshot = input.snapshot
        val target = snapshot.elementAtPath(listOf(1)) {}
        val nested = snapshot.elementAtPath(listOf(1, 0)) {}
        val collector =
            input.observe(expected = expected, target = target, isIncludingComments = true)
        val observed = assertNotNull(collector.result())
        assertEquals(expected = target, actual = observed.observedSource)
        assertEquals(expected = "v", actual = observed.attributes.single().value)
        assertEquals(expected = "", actual = observed.namespaces[""])
        assertEquals(expected = "urn:p", actual = observed.namespaces["p"])
        val child = assertNotNull(collector.result(nested))
        assertSame(expected = child, actual = observed.children.last())
        assertEquals(expected = "urn:new", actual = child.namespaces["p"])
        val context = assertNotNull(observed.enclosingXmlContext)
        assertEquals(expected = input.root, actual = context.observedElement)
        assertEquals(expected = "xml:lang", actual = context.attributes.single().name.qualifiedName)
        assertEquals(expected = "en", actual = context.attributes.single().value)
        assertNull(context.enclosing)
        assertNull(collector.result(input.root))
        for (key in snapshot.children(input.root) {}) {
            assertEquals(expected = key == target, actual = collector.hasNode(key))
        }
    }

    @Test
    fun excludesDocumentMiscellany() {
        val input = ProjectionInput("<!--head--><r/><?tail data?>")
        val expected = "<!--head-->\n<r></r>\n<?tail data?>"
        val collector = input.observe(expected = expected, isIncludingComments = true)
        val document = input.snapshot.children(input.snapshot.documentKey) {}
        assertFalse(collector.hasNode(document.first()))
        assertTrue(collector.hasNode(input.root))
        assertFalse(collector.hasNode(document.last()))
        assertTrue(assertNotNull(collector.result()).children.isEmpty())
    }

    @Test
    fun omitsUnselectedTarget() {
        val input = ProjectionInput("<r><child/></r>")
        val child = input.snapshot.elementAtPath(listOf(0)) {}
        val collector = input.observe(expected = "<child></child>", subtree = child)
        assertNull(collector.receipt().root)
        assertNull(collector.result(child))
        assertFalse(collector.hasNode(input.root))
        assertFalse(collector.hasNode(child))
    }

    @Test
    fun recordsInheritedLanguage() {
        val input = ProjectionInput("<r xml:lang='en'><c/></r>")
        val child = input.snapshot.elementAtPath(listOf(0)) {}
        val collector =
            input.observe(expected = """<c xml:lang="en"></c>""", target = child, subtree = child)
        val result = assertNotNull(collector.result())
        assertNull(result.enclosingXmlContext)
        val language = result.attributes.single()
        assertEquals(
            expected = CanonicalProjectionOrigin.CONTEXT_INHERITED,
            actual = language.origin,
        )
        assertEquals(expected = input.root, actual = language.observedSource?.element)
        assertEquals(expected = "lang", actual = language.observedSource?.localName)
        assertEquals(expected = "en", actual = language.value)
        assertFalse(collector.hasNode(input.root))
    }

    @Test
    fun withholdsIncompleteProjection() {
        val exact = CanonicalProjectionLimits(maxEvents = 6, maxTextCharacters = 2)
        val successful = ProjectionInput(GAP_XML).observe(expected = MERGED_XML, limits = exact)
        assertNotNull(successful.receipt().root)
        val cases =
            listOf(
                exact.copy(maxEvents = 5) to CanonicalProjectionRejection.EVENT_LIMIT,
                exact.copy(maxTextCharacters = 1) to CanonicalProjectionRejection.TEXT_LIMIT,
                exact.copy(maxWork = 0) to CanonicalProjectionRejection.WORK_LIMIT,
            )
        for ((limits, reason) in cases) {
            val input = ProjectionInput(GAP_XML)
            val selection =
                XmlNodeSelection.Builder(input.snapshot, writerWork())
                    .includeSubtree(input.snapshot.documentKey)
                    .build()
            val collector =
                CanonicalProjectionCollector(
                    input.snapshot,
                    input.root,
                    CanonicalProjectionBudget(limits) {},
                )
            val failure =
                assertFailsWith<CanonicalProjectionException> {
                    CanonicalSelectionWriter.write(
                        selection = selection,
                        options = CanonicalSelectionOptions(maxOutputBytes = MERGED_XML.length),
                        work = writerWork(),
                        projection = collector,
                    )
                }
            assertEquals(expected = reason, actual = failure.reason)
            val unpublished = assertFailsWith<CanonicalProjectionException> { collector.receipt() }
            assertEquals(
                expected = CanonicalProjectionRejection.INVALID_TRACE,
                actual = unpublished.reason,
            )
        }
    }
}
