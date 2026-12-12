package kotlinxmlsigner.internal.transform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.assertReferenceFailure
import kotlinxmlsigner.internal.reference.referenceWork
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal class OrderedSelectionTest {
    private val work = referenceWork()
    private val snapshot = XmlSnapshot.prepare(xml = "<r><a k='v'><b/></a><b/></r>", work = work)
    private val input = XmlReferenceSelection.rootElement(snapshot, work)
    private val first = snapshot.elementAtPath(listOf(0)) {}
    private val leaf = snapshot.elementAtPath(listOf(0, 0)) {}
    private val last = snapshot.elementAtPath(listOf(1)) {}
    private val invalid = XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT
    private val limited = XmlReferenceRejection.SELECTION_LIMIT

    @Test
    fun appliesClausesInOrder() {
        val intersect = XPathSubtreeClause(XPathSubtreeOperation.INTERSECT, listOf(first, leaf))
        val remove = XPathSubtreeClause(XPathSubtreeOperation.SUBTRACT, listOf(first))
        val restore = XPathSubtreeClause(XPathSubtreeOperation.UNION, listOf(leaf, last))
        val forward =
            OrderedXPathSubtreeFilter.apply(input, listOf(intersect, remove, restore), work)
        val reversed =
            OrderedXPathSubtreeFilter.apply(input, listOf(restore, remove, intersect), work)
        assertEquals(expected = listOf(leaf, last), actual = members(forward))
        assertEquals(expected = emptyList(), actual = members(reversed))
        assertEquals(expected = input.targetKey, actual = forward.targetKey)
    }

    @Test
    fun intersectsWithOriginalInput() {
        val pruned = input.withoutSubtree(first, work)
        val restore = XPathSubtreeClause(XPathSubtreeOperation.UNION, listOf(snapshot.documentKey))
        val filtered = OrderedXPathSubtreeFilter.apply(pruned, listOf(restore), work)
        assertEquals(expected = listOf(snapshot.rootKey, last), actual = members(filtered))
        val attribute = snapshot.attributeKey(element = first, namespaceUri = "", localName = "k")
        assertTrue(input.contains(attribute, work))
        assertFalse(filtered.contains(attribute, work))
    }

    @Test
    fun checksClauseAndNodeBudgets() {
        assertReferenceFailure(invalid) {
            OrderedXPathSubtreeFilter.apply(input, emptyList(), work)
        }
        val remove = XPathSubtreeClause(XPathSubtreeOperation.SUBTRACT, listOf(snapshot.rootKey))
        val limits =
            XmlReferenceLimits(maxSelectionAtoms = snapshot.nodeCount, maxRegistryEntries = 1)
        val result = OrderedXPathSubtreeFilter.apply(input, listOf(remove), referenceWork(limits))
        assertEquals(expected = emptyList(), actual = members(result))
        val smaller = referenceWork(limits.copy(maxSelectionAtoms = snapshot.nodeCount - 1))
        assertReferenceFailure(limited) {
            OrderedXPathSubtreeFilter.apply(input, listOf(remove), smaller)
        }
        assertReferenceFailure(limited) {
            OrderedXPathSubtreeFilter.apply(input, listOf(remove, remove), referenceWork(limits))
        }
    }

    @Test
    fun evaluatesBoundedPredicates() {
        val maximum = 1_024
        val padded = "true()".padStart(maximum)
        assertSame(expected = input, actual = predicate(padded))
        assertReferenceFailure(limited) { predicate("$padded ") }
        assertEquals(expected = emptyList(), actual = members(predicate("false()")))
        val positive = predicate("ancestor-or-self :: a")
        assertEquals(expected = listOf(first, leaf), actual = members(positive))
        assertTrue(
            positive.contains(
                snapshot.attributeKey(element = first, namespaceUri = "", localName = "k"),
                work,
            ),
        )
        val negative = predicate("not( ancestor-or-self::a )")
        assertEquals(expected = listOf(snapshot.rootKey, last), actual = members(negative))
        assertReferenceFailure(invalid) { predicate("ancestor-or-self::*") }
    }

    @Test
    fun removesOnlyItsOwnSignature() {
        val transform = "<Transform Algorithm='${SignatureAlgorithms.ENVELOPED}'/>"
        val source = envelopedSource(transform)
        val key = source.elementAtPath(listOf(0, 0, 0, 0, 0)) {}
        val signature = source.elementAtPath(listOf(0)) {}
        val other = source.elementAtPath(listOf(1)) {}
        val all = XmlReferenceSelection.rootElement(source, work)
        val output = EnvelopedSignatureTransform.apply(all, key, work)
        assertFalse(output.contains(signature, work))
        assertFalse(output.contains(key, work))
        assertTrue(output.contains(other, work))
        assertTrue(all.contains(signature, work))
        assertEquals(expected = signature, actual = source.findId("signer"))
        val foreign = envelopedSource(transform)
        assertReferenceFailure(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
            EnvelopedSignatureTransform.apply(
                all,
                foreign.elementAtPath(listOf(0, 0, 0, 0, 0)) {},
                work,
            )
        }
    }

    @Test
    fun rejectsWrongTransformContext() {
        val algorithm = SignatureAlgorithms.ENVELOPED
        val malformed =
            listOf(
                "<Transform/>",
                "<Transform Algorithm='wrong'/>",
                "<Transform xmlns:p='urn:p' p:Algorithm='$algorithm'/>",
                "<Other Algorithm='$algorithm'/>",
                "<Transform xmlns='' Algorithm='$algorithm'/>",
            )
        for (transform in malformed) {
            val source = envelopedSource(transform)
            val all = XmlReferenceSelection.rootElement(source, work)
            val key = source.elementAtPath(listOf(0, 0, 0, 0, 0)) {}
            assertReferenceFailure(invalid) { EnvelopedSignatureTransform.apply(all, key, work) }
        }
        val standalone =
            "<Transform xmlns='${SignatureAlgorithms.NAMESPACE}' Algorithm='$algorithm'/>"
        val source = XmlSnapshot.prepare(xml = standalone, work = work)
        val all = XmlReferenceSelection.rootElement(source, work)
        assertReferenceFailure(invalid) {
            EnvelopedSignatureTransform.apply(all, source.rootKey, work)
        }
    }

    private fun envelopedSource(transform: String): XmlSnapshot {
        val xml =
            "<r xmlns='${SignatureAlgorithms.NAMESPACE}'>" +
                "<Signature xml:id='signer'><SignedInfo><Reference><Transforms>$transform" +
                "</Transforms></Reference></SignedInfo></Signature><Signature/></r>"
        return XmlSnapshot.prepare(xml = xml, work = work)
    }

    private fun predicate(expression: String): XmlNodeSelection =
        BoundedBooleanXPathFilter.apply(
            input = input,
            expression = expression,
            namespaces = emptyMap(),
            work = work,
        )

    private fun members(selection: XmlNodeSelection): List<XmlNodeKey> =
        listOf(snapshot.documentKey, snapshot.rootKey, first, leaf, last).filter {
            selection.contains(it, work)
        }
}
