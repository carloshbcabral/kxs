package kotlinxmlsigner.internal.reference

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xml.assertXmlRejected
import kotlinxmlsigner.internal.xml.children
import kotlinxmlsigner.internal.xml.elementAtPath
import kotlinxmlsigner.internal.xml.path
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

internal class ReferenceSnapshotTest {
    private val xml = "<r>head<a/><b xml:id='item'><c/></b></r>"
    private val invalid = XmlReferenceRejection.INVALID_KEY
    private val limited = XmlReferenceRejection.SELECTION_LIMIT

    @Test
    fun checksLocationAndElementPath() {
        val work = referenceWork()
        val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
        val target = snapshot.elementAtPath(listOf(1)) {}
        val selection =
            XmlReferenceSelection.resolve(
                snapshot = snapshot,
                present = true,
                value = "#item",
                work = work,
            )
        val mismatch = XmlReferenceRejection.LOCATION_MISMATCH
        assertEquals(expected = target, actual = selection.targetKey)
        selection.requireLocation(expected = target, expectedParent = snapshot.rootKey)
        selection.requirePath(listOf(1), work)
        assertReferenceFailure(mismatch) {
            selection.requireLocation(expected = target, expectedParent = snapshot.documentKey)
        }
        assertReferenceFailure(mismatch) { selection.requireLocation(snapshot.rootKey) }
        assertReferenceFailure(mismatch) { selection.requirePath(listOf(0), work) }
        assertReferenceFailure(mismatch) { selection.requirePath(emptyList(), work) }
        val leaf = snapshot.elementAtPath(listOf(1, 0)) {}
        assertEquals(expected = listOf(1, 0), actual = snapshot.path(leaf) {})
        for (index in listOf(-1, 2)) {
            assertReferenceFailure(invalid) { snapshot.elementAtPath(listOf(index)) {} }
        }
    }

    @Test
    fun requiresRealLocalKeys() {
        val work = referenceWork()
        val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
        val other = XmlSnapshot.prepare(xml = xml, work = work)
        val text = snapshot.children(snapshot.rootKey) {}.first()
        val selection = XmlNodeSelection.Builder(snapshot, work)
        assertReferenceFailure(invalid) { selection.includeSubtree(text) }
        assertReferenceFailure(invalid) { snapshot.recordAtOrdinal(snapshot.nodeCount) }
        assertReferenceFailure(invalid) { snapshot.element(snapshot.documentKey) }
        assertReferenceFailure(invalid) {
            snapshot.attributeKey(
                element = snapshot.rootKey,
                namespaceUri = "",
                localName = "absent",
            )
        }
        assertReferenceFailure(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
            selection.includeSubtree(other.rootKey)
        }
    }

    @Test
    fun chargesDistinctAtomsOnly() {
        val snapshot = XmlSnapshot.prepare(xml = xml, work = referenceWork())
        val work = referenceWork(XmlReferenceLimits(maxSelectionAtoms = 1))
        val builder = XmlNodeSelection.Builder(snapshot, work)
        builder.includeSubtree(snapshot.rootKey).includeSubtree(snapshot.rootKey)
        val target = checkNotNull(snapshot.findId("item"))
        assertReferenceFailure(limited) { builder.includeAtom(target) }
        val selection = builder.build()
        assertTrue(selection.contains(target, work))
        assertReferenceFailure(limited) { selection.withoutSubtree(target, work) }
        assertReferenceFailure(XmlReferenceRejection.LOCATION_MISMATCH) {
            selection.requirePath(listOf(1), work)
        }
        val pruneWork = referenceWork(XmlReferenceLimits(maxSelectionAtoms = 2))
        val once = selection.withoutSubtree(target, pruneWork)
        val twice = once.withoutSubtree(target, pruneWork)
        assertFalse(twice.contains(target, pruneWork))
        assertTrue(selection.contains(target, pruneWork))
    }

    @Test
    fun preservesKeysAcrossViews() {
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults)
        val frame = XmlWorkFrame(budget, XmlPhase.BASE)
        val work = XmlSelectionWork(XmlReferenceLimits(), {}, frame)
        val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
        val view = snapshot.unmetered
        assertSame(expected = view, actual = view.unmetered)
        assertSame(expected = snapshot.document, actual = view.document)
        val item = checkNotNull(snapshot.findId("item"))
        val before = budget.total(XmlCost.TREE)
        val descendants = view.children(item) {}
        assertEquals(expected = 1, actual = descendants.size)
        assertEquals(expected = before, actual = budget.total(XmlCost.TREE))
        assertEquals(expected = descendants, actual = snapshot.children(item) {})
        // Parent lookup, one child record and the retained key.
        val reads = 3L
        assertEquals(expected = before + reads, actual = budget.total(XmlCost.TREE))
    }

    @Test
    fun coalescesOnlyAdjacentText() {
        val raw = "<r>a<![CDATA[b]]>c<!--m-->d<?pi ok?>e</r>"
        val snapshot = XmlSnapshot.prepare(xml = raw, work = referenceWork())
        val expected =
            listOf(
                XmlText("abc"),
                XmlComment("m"),
                XmlText("d"),
                XmlInstruction(target = "pi", data = "ok"),
                XmlText("e"),
            )
        assertEquals(expected = expected, actual = snapshot.element(snapshot.rootKey).children)
        val document = SecureXmlReader.read(xml, XmlLimits()) {}
        assertXmlRejected(XmlRejection.DEPTH_LIMIT) {
            XmlSnapshot.fromDocument(
                document = document,
                limits = XmlLimits(maxDepth = 2),
                work = referenceWork(),
            )
        }
    }

    @Test
    fun chargesNamespaceContextOnce() {
        val source =
            XmlSnapshot.prepare(xml = "<r xmlns:p='urn:p'><p:a/></r>", work = referenceWork())
        val child = source.elementAtPath(listOf(0)) {}
        // Two ancestors including the element, two built-in bindings and one declaration.
        val visits = 5
        val short = referenceWork(XmlReferenceLimits(maxNamespaceVisits = visits - 1))
        assertReferenceFailure(limited) { source.namespaceContext(child, short) }
        val work = referenceWork(XmlReferenceLimits(maxNamespaceVisits = visits))
        val expected = mapOf("xml" to SNAPSHOT_XML_URI, "" to "", "p" to "urn:p")
        assertEquals(expected = expected, actual = source.namespaceContext(child, work))
        assertEquals(expected = expected, actual = source.namespaceContext(child, work))
        assertNull(source.namespaceKey(child, "", work))
        assertNull(source.namespaceKey(child, "missing", work))
        assertReferenceFailure(limited) { source.namespaceAxis(child, work) }
    }

    @Test
    fun scopesBindingsToOwners() {
        val source = "<r xmlns='urn:r' xmlns:p='urn:p'><a xmlns='' xmlns:p='urn:q' p:x='v'/></r>"
        val work = referenceWork()
        val snapshot = XmlSnapshot.prepare(xml = source, work = work)
        val child = snapshot.elementAtPath(listOf(0)) {}
        val rootBinding = checkNotNull(snapshot.namespaceKey(snapshot.rootKey, "p", work))
        val binding = checkNotNull(snapshot.namespaceKey(child, "p", work))
        val attribute =
            snapshot.attributeKey(element = child, namespaceUri = "urn:q", localName = "x")
        assertEquals(
            expected = "urn:p",
            actual = snapshot.namespaceContext(snapshot.rootKey, work)["p"],
        )
        assertEquals(expected = "urn:q", actual = snapshot.namespaceContext(child, work)["p"])
        assertNull(snapshot.namespaceKey(child, "", work))
        val shell = XmlNodeSelection.Builder(snapshot, work).includeElementShell(child).build()
        assertTrue(shell.contains(attribute, work))
        assertTrue(shell.contains(binding, work))
        assertFalse(shell.contains(rootBinding, work))
    }
}
