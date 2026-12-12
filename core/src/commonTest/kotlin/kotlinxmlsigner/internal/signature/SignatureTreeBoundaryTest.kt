package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val DIRECT_CHILDREN = 5L
private const val ELEMENT_NAME = "Signature"
private const val DS_URI = SignatureAlgorithms.NAMESPACE
private const val WRONG = "urn:other"

internal class SignatureTreeBoundaryTest {
    @Test
    fun requireNameAndNamespace() {
        val tree = read("""<a:Signature xmlns:a="$DS_URI">text</a:Signature>""")
        val key = tree.snapshot.rootKey
        val child = tree.snapshot.recordAtOrdinal(key.ordinal + 1).key
        assertTrue(tree.isElement(key, ELEMENT_NAME))
        assertFalse(tree.isElement(key, "Object"))
        assertFalse(tree.isElement(child, ELEMENT_NAME))
        assertEquals(expected = DS_URI, actual = tree.element(key, ELEMENT_NAME).name.namespaceUri)
        reject { tree.element(key, "Object") }
        reject { tree.element(child, ELEMENT_NAME) }
        val other = read("""<Signature xmlns="$WRONG"/>""")
        val foreign = other.snapshot.rootKey
        assertFalse(other.isElement(foreign, ELEMENT_NAME))
        reject { other.element(foreign, ELEMENT_NAME) }
        assertEquals(
            expected = WRONG,
            actual =
                other
                    .element(foreign, localName = ELEMENT_NAME, namespace = WRONG)
                    .name
                    .namespaceUri,
        )
    }

    @Test
    fun meterDirectChildren() {
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults)
        val frame = XmlWorkFrame(budget, XmlPhase.BASE)
        val tree = read("<r> \t&#xD;\n<!--skip--><?p ok?><a><nested/></a><b/></r>", frame)
        val key = tree.snapshot.rootKey
        val before = budget.used(XmlPhase.BASE, XmlCost.TREE)
        // One parent lookup, then recordAtOrdinal and record for each direct child.
        // The text, comment and processing instruction also incur both reads.
        val traversal = 1 + 2 * DIRECT_CHILDREN
        val selected = tree.boundedElements(key, 2)
        assertEquals(
            expected = before + traversal + 2,
            actual = budget.used(XmlPhase.BASE, XmlCost.TREE),
        )
        assertEquals(
            expected = listOf("a", "b"),
            actual = selected.map { tree.snapshot.element(it).name.localName },
        )
        val beforeRejection = budget.used(XmlPhase.BASE, XmlCost.TREE)
        reject(SignatureRejection.VALUE_LIMIT) { tree.boundedElements(key, 1) }
        assertEquals(
            expected = beforeRejection + traversal,
            actual = budget.used(XmlPhase.BASE, XmlCost.TREE),
        )
    }

    @Test
    fun rejectNonXmlWhitespace() {
        val tree = read("<r> \u00a0<a/></r>")
        reject { tree.elements(tree.snapshot.rootKey) }
        val reason = SignatureRejection.UNSUPPORTED_PARAMETERS
        reject(reason) { tree.elements(tree.snapshot.rootKey, reason) }
        for (separator in " \t\r\n") assertTrue(isSignatureWhitespace(separator))
        assertFalse(isSignatureWhitespace('\u00a0'))
    }

    @Test
    fun countUtf16AcrossTextSegments() {
        val tree = read("<r>a<!--skip--><?test ok?>\uD83D\uDE00</r>")
        val expected = "a\uD83D\uDE00"
        val key = tree.snapshot.rootKey
        assertEquals(expected = expected, actual = tree.text(key, expected.length))
        reject(SignatureRejection.VALUE_LIMIT) { tree.text(key, expected.length - 1) }
        val nested = read("<r>a<b/>c</r>")
        reject { nested.text(nested.snapshot.rootKey, expected.length) }
        val empty = read("<r><?ignored x?><!--skip--></r>")
        assertEquals(expected = "", actual = empty.text(empty.snapshot.rootKey, 0))
    }

    @Test
    fun enforceAttributesAndIds() {
        val allowed = setOf("Id", "URI")
        val tree = read("""<r xmlns:p="$WRONG" URI="#p" Id="_a.b-1"/>""")
        val expected = mapOf("Id" to "_a.b-1", "URI" to "#p")
        assertEquals(expected = expected, actual = tree.attributes(tree.snapshot.rootKey, allowed))
        val cases =
            listOf(
                """<r xmlns:p="$WRONG" p:URI="#p"/>""",
                """<r Type="other"/>""",
                """<r Id="a:b"/>""",
                """<r Id=""/>""",
                """<r Id="1id"/>""",
            )
        val reason = SignatureRejection.UNSUPPORTED_PARAMETERS
        for (xml in cases) {
            val invalid = read(xml)
            reject(reason) { invalid.attributes(invalid.snapshot.rootKey, allowed, reason) }
        }
    }

    private fun read(xml: String, frame: XmlWorkFrame? = null): SignatureTree {
        val work = XmlSelectionWork(XmlReferenceLimits(), {}, frame)
        return SignatureTree(XmlSnapshot.prepare(xml = xml, work = work), work)
    }

    private fun reject(
        reason: SignatureRejection = SignatureRejection.STRUCTURE,
        block: () -> Unit,
    ) {
        val failure = assertFailsWith<SignatureOperationException> { block() }
        assertEquals(expected = reason, actual = failure.reason)
    }
}
