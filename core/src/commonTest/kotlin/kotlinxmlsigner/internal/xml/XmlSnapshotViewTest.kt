package kotlinxmlsigner.internal.xml

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val VIEW_XML =
    "<r xmlns='urn:r' xmlns:p='urn:p'><a xmlns='' a='1' p:a='2'>t</a><b/></r>"
private const val PREFIX_URI = "urn:p"

private fun viewWork(limits: XmlReferenceLimits = XmlReferenceLimits()) =
    XmlSelectionWork(limits) {}

private fun viewRejects(
    expected: XmlReferenceRejection = XmlReferenceRejection.INVALID_KEY,
    operation: () -> Unit,
) {
    val failure = assertFailsWith<XmlReferenceException> { operation() }
    assertEquals(expected = expected, actual = failure.reason)
}

internal class XmlSnapshotViewTest {
    private val snapshot = XmlSnapshot.prepare(xml = VIEW_XML, work = viewWork())
    private val root = snapshot.rootKey
    private val first = snapshot.recordAtOrdinal(root.ordinal + 1).key
    private val text = snapshot.recordAtOrdinal(first.ordinal + 1).key
    private val second = snapshot.recordAtOrdinal(text.ordinal + 1).key

    @Test
    fun checksRecordBoundaries() {
        assertNull(snapshot.recordAtOrdinal(0).node)
        assertSame(expected = snapshot.document.children.single(), actual = snapshot.element(root))
        assertEquals(expected = XmlText("t"), actual = snapshot.record(text).node)
        assertEquals(expected = second.ordinal, actual = snapshot.record(first).subtreeEndExclusive)
        assertEquals(
            expected = second,
            actual = snapshot.recordAtOrdinal(snapshot.nodeCount - 1).key,
        )
        viewRejects { snapshot.recordAtOrdinal(-1) }
        viewRejects { snapshot.recordAtOrdinal(snapshot.nodeCount) }
        viewRejects { snapshot.element(snapshot.documentKey) }
        viewRejects { snapshot.element(text) }
    }

    @Test
    fun rejectsKeysFromAnotherParse() {
        val other = XmlSnapshot.prepare(xml = VIEW_XML, work = viewWork())
        assertEquals(expected = root.ordinal, actual = other.rootKey.ordinal)
        assertNotEquals(illegal = root, actual = other.rootKey)
        viewRejects(XmlReferenceRejection.FOREIGN_SNAPSHOT) { snapshot.record(other.rootKey) }
        val namespace = assertNotNull(other.namespaceKey(other.rootKey, "p", viewWork()))
        viewRejects(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
            snapshot.containsInSubtree(root = root, atom = namespace, work = viewWork())
        }
    }

    @Test
    fun resolvesExpandedAttributes() {
        val plain = snapshot.attributeKey(element = first, namespaceUri = "", localName = "a")
        val qualified =
            snapshot.attributeKey(element = first, namespaceUri = PREFIX_URI, localName = "a")
        assertEquals(expected = "1", actual = snapshot.attribute(plain).value)
        assertEquals(expected = "2", actual = snapshot.attribute(qualified).value)
        assertEquals(expected = first, actual = snapshot.ownerNode(qualified, viewWork()))
        viewRejects {
            snapshot.attributeKey(element = first, namespaceUri = PREFIX_URI, localName = "b")
        }
        viewRejects {
            snapshot.attributeKey(element = first, namespaceUri = "urn:q", localName = "a")
        }
        viewRejects { snapshot.ownerNode(plain.copy(element = second), viewWork()) }
    }

    @Test
    fun omitsClearedDefaultBinding() {
        val work = viewWork()
        val axis = snapshot.namespaceAxis(first, work)
        assertEquals(
            expected = mapOf("xml" to "http://www.w3.org/XML/1998/namespace", "p" to PREFIX_URI),
            actual = axis.associate { it.key.prefix to it.uri },
        )
        for (namespace in axis) {
            assertEquals(expected = first, actual = snapshot.ownerNode(namespace.key, work))
        }
        assertNull(snapshot.namespaceKey(first, "", work))
        assertNull(snapshot.namespaceKey(first, "absent", work))
        val inherited = assertNotNull(snapshot.namespaceKey(second, "", work))
        assertEquals(expected = second, actual = inherited.element)
        viewRejects { snapshot.ownerNode(inherited.copy(element = first), work) }
    }

    @Test
    fun includesOnlySubtreeOwners() {
        val work = viewWork()
        val prefix = assertNotNull(snapshot.namespaceKey(first, "p", work))
        val attribute = snapshot.attributeKey(element = first, namespaceUri = "", localName = "a")
        assertTrue(
            snapshot.containsInSubtree(root = snapshot.documentKey, atom = root, work = work),
        )
        assertTrue(snapshot.containsInSubtree(root = first, atom = first, work = work))
        assertTrue(snapshot.containsInSubtree(root = first, atom = text, work = work))
        assertTrue(snapshot.containsInSubtree(root = first, atom = attribute, work = work))
        assertTrue(snapshot.containsInSubtree(root = first, atom = prefix, work = work))
        assertFalse(snapshot.containsInSubtree(root = first, atom = root, work = work))
        assertFalse(snapshot.containsInSubtree(root = first, atom = second, work = work))
        assertFalse(snapshot.containsInSubtree(root = text, atom = attribute, work = work))
    }

    @Test
    fun cachesContextPerOperation() {
        // Root lookup, two inherited bindings, two declarations, then child and cached parent.
        val work = viewWork(XmlReferenceLimits(maxNamespaceVisits = 7))
        val context = snapshot.namespaceContext(root, work)
        assertEquals(expected = "urn:r", actual = context[""])
        assertSame(expected = context, actual = snapshot.namespaceContext(second, work))
        assertSame(expected = context, actual = snapshot.namespaceContext(second, work))
        viewRejects(XmlReferenceRejection.SELECTION_LIMIT) {
            snapshot.namespaceContext(first, work)
        }
        val next = viewWork(XmlReferenceLimits(maxNamespaceVisits = 0))
        viewRejects(XmlReferenceRejection.SELECTION_LIMIT) {
            snapshot.namespaceContext(second, next)
        }
    }

    @Test
    fun sharesSourceAcrossReadViews() {
        val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), XmlPhase.BASE)
        val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = {}, frame = frame)
        val metered = XmlSnapshot.prepare(xml = VIEW_XML, work = work)
        val before = frame.budget.total(XmlCost.TREE)
        val key = metered.rootKey
        val record = metered.recordAtOrdinal(key.ordinal)
        assertIs<XmlElement>(record.node)
        assertSame(expected = record, actual = metered.record(key))
        val retained = metered.unmetered
        assertSame(expected = metered.document, actual = retained.document)
        assertSame(expected = record, actual = retained.record(key))
        assertEquals(expected = before + 2L, actual = frame.budget.total(XmlCost.TREE))
    }
}
