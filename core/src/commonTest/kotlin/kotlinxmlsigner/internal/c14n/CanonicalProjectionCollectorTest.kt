package kotlinxmlsigner.internal.c14n

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlSnapshotNode

/** Direct observer protocol checks. Writer output and selection are tested separately. */
internal class CanonicalProjectionCollectorTest {
    private val snapshot =
        XmlSnapshot.prepare(
            xml = "<r>v<!--c--><?p data?></r>",
            work = XmlSelectionWork(XmlReferenceLimits()) {},
        )
    private val root = snapshot.rootKey
    private val record = snapshot.record(root)
    private val element = snapshot.element(root)
    private val text = snapshot.recordAtOrdinal(root.ordinal + 1).key
    private val commentRecord = snapshot.recordAtOrdinal(text.ordinal + 1)
    private val instructionRecord = snapshot.recordAtOrdinal(commentRecord.key.ordinal + 1)
    private val comment = assertIs<XmlComment>(commentRecord.node)
    private val instruction = assertIs<XmlInstruction>(instructionRecord.node)

    @Test
    fun rejectsSubstitutedSource() {
        invalidTrace { startRoot(record.copy(), element) }
        invalidTrace { startRoot(record, element.copy()) }
        invalidTrace {
            startRoot()
            text(text, "changed")
        }
        invalidTrace {
            startRoot()
            text(commentRecord.key, comment.value)
        }
        invalidTrace {
            startRoot()
            comment(commentRecord.key, comment.copy())
        }
        invalidTrace {
            startRoot()
            instruction(instructionRecord.key, instruction.copy())
        }
    }

    @Test
    fun refusesUnbalancedTrace() {
        invalidTrace { end(root) }
        invalidTrace {
            startRoot()
            end(snapshot.documentKey)
        }
        invalidTrace {
            startRoot()
            complete()
        }
    }

    @Test
    fun requiresCompletedReceipt() {
        invalidTrace { receipt() }
        invalidTrace {
            startRoot()
            text(text, "v")
            hasNode(text)
        }
        invalidTrace {
            startRoot()
            end(root)
            result()
        }
    }

    @Test
    fun closesAllEventMethods() {
        invalidTrace { finishRoot().startRoot() }
        invalidTrace { finishRoot().text(text, "v") }
        invalidTrace { finishRoot().comment(commentRecord.key, comment) }
        invalidTrace { finishRoot().instruction(instructionRecord.key, instruction) }
        invalidTrace { finishRoot().end(root) }
        invalidTrace { finishRoot().complete() }
    }

    @Test
    fun indexesRetainedEvents() {
        val collector = newCollector().finishRoot()
        val receipt = collector.receipt()
        val observed = assertNotNull(receipt.root)
        assertSame(expected = observed, actual = collector.result())
        assertSame(expected = observed, actual = receipt.element(root))
        assertEquals(
            expected =
                listOf(
                    CanonicalProjectedText(value = "v", observedSources = listOf(text)),
                    CanonicalProjectedComment(commentRecord.key, "c"),
                    CanonicalProjectedInstruction(
                        observedSource = instructionRecord.key,
                        target = "p",
                        data = "data",
                    ),
                ),
            actual = observed.children,
        )
        for (key in listOf(root, text, commentRecord.key, instructionRecord.key)) {
            assertTrue(collector.hasNode(key))
        }
    }

    @Test
    fun matchesOriginByIdentity() {
        val source =
            XmlSnapshot.prepare(
                xml = "<r xml:lang='en'><c/></r>",
                work = XmlSelectionWork(XmlReferenceLimits()) {},
            )
        val parent = source.rootKey
        val child = source.recordAtOrdinal(parent.ordinal + 1).key
        val key =
            source.attributeKey(
                element = parent,
                namespaceUri = "http://www.w3.org/XML/1998/namespace",
                localName = "lang",
            )
        val language = source.attribute(key)
        val origins =
            CanonicalProjectionOrigins(
                source,
                CanonicalProjectionBudget(CanonicalProjectionLimits()) {},
            )
        val own = origins.attributes(parent, listOf(language)).single()
        val inherited = origins.attributes(child, listOf(language)).single()
        val derived = origins.attributes(child, listOf(language.copy())).single()
        assertEquals(expected = CanonicalProjectionOrigin.SOURCE_ATOM, actual = own.origin)
        assertEquals(expected = key, actual = own.observedSource)
        assertEquals(
            expected = CanonicalProjectionOrigin.CONTEXT_INHERITED,
            actual = inherited.origin,
        )
        assertEquals(expected = key, actual = inherited.observedSource)
        assertEquals(expected = CanonicalProjectionOrigin.CONTEXT_DERIVED, actual = derived.origin)
        assertEquals(expected = "en", actual = derived.value)
        assertNull(derived.observedSource)
    }

    private fun newCollector() =
        CanonicalProjectionCollector(
            snapshot = snapshot,
            target = root,
            budget = CanonicalProjectionBudget(CanonicalProjectionLimits()) {},
        )

    private fun invalidTrace(action: CanonicalProjectionCollector.() -> Unit) {
        val failure = assertFailsWith<CanonicalProjectionException> { newCollector().action() }
        assertEquals(expected = CanonicalProjectionRejection.INVALID_TRACE, actual = failure.reason)
    }

    private fun CanonicalProjectionCollector.startRoot(
        source: XmlSnapshotNode = record,
        node: XmlElement = element,
    ) {
        begin(
            record = source,
            node = node,
            attributes = node.attributes,
            namespaces = node.namespaces,
        )
    }

    private fun CanonicalProjectionCollector.finishRoot(): CanonicalProjectionCollector {
        startRoot()
        text(text, "v")
        comment(commentRecord.key, comment)
        instruction(instructionRecord.key, instruction)
        end(root)
        complete()
        return this
    }
}
