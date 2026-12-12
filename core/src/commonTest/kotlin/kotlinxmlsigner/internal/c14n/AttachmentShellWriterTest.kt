package kotlinxmlsigner.internal.c14n

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlTimestampBudget
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkLimit
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val SHELL_LIMIT = 4096
private const val OUTER = "urn:outer"
private const val INNER = "urn:inner"

private fun name(local: String, uri: String = "", prefix: String = "") =
    XmlName(namespaceUri = uri, localName = local, prefix = prefix)

private fun root(vararg content: XmlNode) =
    XmlElement(
        name = name("r"),
        namespaces = emptyList(),
        attributes = emptyList(),
        children = content.toList(),
    )

private fun shell(
    document: XmlDocument,
    comments: Boolean = true,
    limit: Int = SHELL_LIMIT,
    work: XmlTraversalWork = XmlTraversalWork(checkpoint = {}),
    observe: (XmlNode, Int) -> Unit = { _, _ -> },
): ByteArray =
    AttachmentShellWriter.write(
        document = document,
        includeComments = comments,
        maxOutputBytes = limit,
        work = work,
        observe = observe,
    )

private fun rejects(reason: XmlRejection, vararg nodes: XmlNode) {
    val failure = assertFailsWith<XmlProcessingException> { shell(XmlDocument(nodes.toList())) }
    assertEquals(expected = reason, actual = failure.reason)
}

/** Structural shell bytes and insertion points are independent of canonicalization. */
internal class AttachmentShellWriterTest {
    @Test
    fun preservesNamespaceScopes() {
        val whitespace = charArrayOf('\t', '\n', '\r').concatToString()
        val nested =
            root(root())
                .copy(
                    name = name(local = "item", uri = INNER, prefix = "p"),
                    namespaces =
                        listOf(
                            XmlNamespace(prefix = "p", uri = INNER),
                            XmlNamespace(prefix = "", uri = ""),
                        ),
                )
        val sibling = root().copy(name = name(local = "tail", uri = OUTER, prefix = "p"))
        val envelope =
            root(nested, sibling)
                .copy(
                    name = name(local = "r", uri = OUTER),
                    namespaces =
                        listOf(
                            XmlNamespace(prefix = "z", uri = "urn:unused?a=1&b=2"),
                            XmlNamespace(prefix = "p", uri = OUTER),
                            XmlNamespace(prefix = "", uri = OUTER),
                        ),
                    attributes =
                        listOf(
                            XmlAttribute(name(local = "id", uri = OUTER, prefix = "p"), "2"),
                            XmlAttribute(name("z"), "<&\"$whitespace>"),
                            XmlAttribute(name("a"), "1"),
                        ),
                )
        val expected =
            """<r xmlns="urn:outer" xmlns:p="urn:outer" xmlns:z="urn:unused?a=1&amp;b=2" """ +
                """a="1" z="&lt;&amp;&quot;&#x9;&#xA;&#xD;>" p:id="2">""" +
                """<p:item xmlns="" xmlns:p="urn:inner"><r></r></p:item><p:tail></p:tail></r>"""
        assertContentEquals(
            expected = expected.encodeToByteArray(),
            actual = shell(XmlDocument(listOf(envelope))),
        )
    }

    @Test
    fun separatesOutsideNodes() {
        val element =
            root(
                XmlComment("mid"),
                XmlInstruction(target = "go", data = ""),
                XmlText("<&>\r"),
                XmlInstruction(target = "end", data = "x"),
            )
        val document =
            XmlDocument(
                listOf(
                    XmlText(" \n\t\r"),
                    XmlComment("first"),
                    XmlInstruction(target = "before", data = "a&b"),
                    element,
                    XmlInstruction(target = "after", data = ""),
                    XmlComment("last"),
                    XmlText("\t"),
                ),
            )
        val full =
            """
            <!--first-->
            <?before a&b?>
            <r><!--mid--><?go?>&lt;&amp;&gt;&#xD;<?end x?></r>
            <?after?>
            <!--last-->
            """
                .trimIndent()
        val reduced = "<?before a&b?>\n<r><?go?>&lt;&amp;&gt;&#xD;<?end x?></r>\n<?after?>"
        assertContentEquals(expected = full.encodeToByteArray(), actual = shell(document))
        assertContentEquals(
            expected = reduced.encodeToByteArray(),
            actual = shell(document, comments = false),
        )
    }

    @Test
    fun observesMarkerByteOffset() {
        val decoy = XmlText("")
        val marker = XmlText("")
        val first = XmlText("€&\uD83D\uDE00")
        val comment = XmlComment("skip")
        val nested = root(first, comment, marker)
        val end = XmlText("é")
        val envelope = root(decoy, nested, end)
        val order = listOf(envelope, decoy, nested, first, comment, marker, end)
        val prefix = "<r><r>€&amp;\uD83D\uDE00"
        val expected = (prefix + "</r>é</r>").encodeToByteArray()
        val positions = mutableListOf<Int>()
        val offsets = mutableListOf<Int>()
        val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), XmlPhase.ATTACH)
        val result =
            shell(
                document = XmlDocument(listOf(envelope)),
                comments = false,
                limit = expected.size,
                work = XmlTraversalWork(checkpoint = {}, frame = frame),
            ) { node, offset ->
                assertSame(expected = order[offsets.size], actual = node)
                offsets.add(offset)
                if (node === marker) positions.add(offset)
            }
        val start = "<r>".encodeToByteArray().size
        val insertion = prefix.encodeToByteArray().size
        val close = "</r>".encodeToByteArray().size
        assertEquals(
            expected = listOf(0, start, start, 2 * start, insertion, insertion, insertion + close),
            actual = offsets,
        )
        assertEquals(expected = listOf(insertion), actual = positions)
        assertContentEquals(expected = expected, actual = result)
        assertEquals(expected = order.size.toLong(), actual = frame.budget.total(XmlCost.TREE))
        assertEquals(
            expected = expected.size.toLong(),
            actual = frame.budget.used(XmlPhase.ATTACH, XmlCost.OUTPUT),
        )
        assertEquals(expected = 0L, actual = frame.budget.total(XmlCost.CANONICAL))
    }

    @Test
    fun rejectsMalformedShells() {
        val malformed = XmlRejection.MALFORMED_XML
        rejects(malformed)
        rejects(malformed, XmlText(" \t"), XmlComment("only"))
        rejects(malformed, root(), root())
        rejects(malformed, XmlText("x"), root())
        rejects(malformed, root(), XmlText("\u00A0"))
        for (node in
            listOf(
                XmlComment("a--b"),
                XmlComment("a-"),
                XmlInstruction(target = "", data = "value"),
                XmlInstruction(target = "XmL", data = ""),
                XmlInstruction(target = "ok", data = "x?>y"),
            )) {
            rejects(malformed, root(node))
        }
    }

    @Test
    fun rejectsInconsistentNames() {
        val first = XmlNamespace(prefix = "a", uri = INNER)
        val second = XmlNamespace(prefix = "b", uri = INNER)
        val invalid = XmlRejection.INVALID_NAMESPACE
        rejects(invalid, root().copy(name = name(local = "r", uri = INNER, prefix = "a")))
        rejects(invalid, root().copy(namespaces = listOf(first, first)))
        rejects(
            invalid,
            root().copy(namespaces = listOf(XmlNamespace(prefix = "p", uri = "relative"))),
        )
        val a = XmlAttribute(name(local = "v", uri = INNER, prefix = "a"), "1")
        val b = XmlAttribute(name(local = "v", uri = INNER, prefix = "b"), "2")
        rejects(invalid, root().copy(attributes = listOf(a)))
        rejects(
            XmlRejection.DUPLICATE_ATTRIBUTE,
            root().copy(namespaces = listOf(first, second), attributes = listOf(a, b)),
        )
    }

    @Test
    fun ownsExactShellBytes() {
        val document = XmlDocument(listOf(root(XmlText("é&"))))
        val expected = "<r>é&amp;</r>".encodeToByteArray()
        val output = shell(document, limit = expected.size)
        assertContentEquals(expected = expected, actual = output)
        output.fill(0)
        assertFailsWith<CanonicalOutputLimitExceeded> { shell(document, limit = expected.size - 1) }
        assertContentEquals(expected = expected, actual = shell(document, limit = expected.size))
    }

    @Test
    fun billsVisitsBeforeObservation() {
        val document = XmlDocument(listOf(root(XmlComment("omitted"), XmlText("x"))))
        val policy = XmlWorkPolicy(stage = mapOf((XmlPhase.ATTACH to XmlCost.TREE) to 2L))
        val frame = XmlWorkFrame(XmlWorkBudget(policy), XmlPhase.ATTACH)
        val offsets = mutableListOf<Int>()
        val failure =
            assertFailsWith<XmlWorkLimit> {
                shell(
                    document = document,
                    comments = false,
                    work = XmlTraversalWork(checkpoint = {}, frame = frame),
                ) { _, offset ->
                    offsets.add(offset)
                }
            }
        assertEquals(expected = XmlTimestampBudget.TREE_WORK, actual = failure.budget)
        assertEquals(expected = XmlPhase.ATTACH, actual = failure.phase)
        assertEquals(expected = XmlCost.TREE, actual = failure.cost)
        assertFalse(failure.isCumulative)
        assertEquals(expected = 2L, actual = frame.budget.total(XmlCost.TREE))
        assertEquals(expected = listOf(0, "<r>".length), actual = offsets)
        assertEquals(expected = "<r>".length.toLong(), actual = frame.budget.total(XmlCost.OUTPUT))
    }

    @Test
    fun billsPriorOutput() {
        val document = XmlDocument(listOf(root()))
        val size = "<r></r>".length
        val budget =
            XmlWorkBudget(XmlWorkPolicy(aggregate = mapOf(XmlCost.OUTPUT to size.toLong())))
        XmlWorkFrame(budget, XmlPhase.IMPRINT).emitted(1)
        val work = XmlTraversalWork(checkpoint = {}, frame = XmlWorkFrame(budget, XmlPhase.ATTACH))
        val failure = assertFailsWith<XmlWorkLimit> { shell(document, limit = size, work = work) }
        assertEquals(expected = XmlTimestampBudget.OUTPUT_WORK, actual = failure.budget)
        assertTrue(failure.isCumulative)
        assertEquals(expected = size.toLong(), actual = budget.total(XmlCost.OUTPUT))
        assertEquals(
            expected = size.toLong() - 1,
            actual = budget.used(XmlPhase.ATTACH, XmlCost.OUTPUT),
        )
    }

    @Test
    fun cancelsAtTheMarker() {
        val marker = XmlText("")
        val root = root(marker, XmlText("unreached"))
        val cancelled = CancellationException("Stop at marker")
        val visited = mutableListOf<XmlNode>()
        val work =
            XmlTraversalWork(checkpoint = { if (visited.lastOrNull() === marker) throw cancelled })
        val failure =
            assertFailsWith<CancellationException> {
                shell(XmlDocument(listOf(root)), work = work) { node, _ -> visited.add(node) }
            }
        assertSame(expected = cancelled, actual = failure)
        assertEquals(expected = listOf(root, marker), actual = visited)
    }
}
