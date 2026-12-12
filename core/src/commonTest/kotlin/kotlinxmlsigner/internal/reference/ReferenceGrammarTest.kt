package kotlinxmlsigner.internal.reference

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

internal fun referenceWork(
    limits: XmlReferenceLimits = XmlReferenceLimits(),
    checkpoint: () -> Unit = {},
): XmlSelectionWork = XmlSelectionWork(limits, checkpoint)

internal fun assertReferenceFailure(expected: XmlReferenceRejection, action: () -> Unit) {
    val failure = assertFailsWith<XmlReferenceException> { action() }
    assertEquals(expected = expected, actual = failure.reason)
    assertNull(failure.cause)
    assertEquals(expected = "XML reference rejected: ${expected.name}.", actual = failure.message)
}

internal class ReferenceGrammarTest {
    private val malformed = XmlReferenceRejection.MALFORMED_REFERENCE
    private val unsupported = XmlReferenceRejection.UNSUPPORTED_REFERENCE

    @Test
    fun distinguishesAbsentAndEmpty() {
        val work = referenceWork()
        assertReferenceFailure(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT) {
            XmlReferenceSelection.describe(present = false, value = null, work = work)
        }
        assertReferenceFailure(malformed) {
            XmlReferenceSelection.describe(present = true, value = null, work = work)
        }
        val empty = XmlParsedReference(XmlReferenceForm.DOCUMENT)
        for (uri in listOf("", " \t\n ")) {
            assertEquals(expected = empty, actual = describe(uri))
        }
        assertReferenceFailure(malformed) { describe("#") }
        assertReferenceFailure(unsupported) { describe("relative.xml#id") }
    }

    @Test
    fun mapsSpacesThenDecodesOnce() {
        val work = referenceWork()
        val spaced = "\r a   b \n"
        assertEquals(expected = "a b", actual = XmlReferenceUri.map(spaced, work))
        val fragment = XmlReferenceUri.decodeFragment("a+b%20%c3%A9%25", work)
        assertEquals(expected = "a+b é%", actual = fragment)
        assertEquals(expected = 4, actual = work.decodedPercentTriplets)
        val target = XmlParsedReference(XmlReferenceForm.SHORTHAND, "é")
        assertEquals(expected = target, actual = describe(" \t#%C3%a9 \n"))
        assertReferenceFailure(malformed) { describe("#%2541") }
        assertReferenceFailure(malformed) { describe("#a+b") }
    }

    @Test
    fun rejectsMalformedEscapes() {
        val invalid = listOf("%", "%0", "%g0", "%0G", "%:0", "%[0", "%/0", "%FF", "%C3", "%C0%80")
        for (suffix in invalid) {
            assertReferenceFailure(malformed) { describe("#a$suffix") }
        }
        assertReferenceFailure(malformed) { describe("#a\uD800") }
        assertReferenceFailure(malformed) { describe("#\uDC00") }
    }

    @Test
    fun appliesLimitsBeforeMapping() {
        val uri = " #é "
        val bytes = uri.encodeToByteArray().size
        val exact = XmlReferenceLimits(maxUriUtf8Bytes = bytes)
        val accepted = XmlReferenceSelection.describe(true, uri, referenceWork(exact))
        assertEquals(
            expected = XmlParsedReference(XmlReferenceForm.SHORTHAND, "é"),
            actual = accepted,
        )
        val smaller = referenceWork(exact.copy(maxUriUtf8Bytes = bytes - 1))
        assertReferenceFailure(XmlReferenceRejection.REFERENCE_LIMIT) {
            XmlReferenceSelection.describe(true, uri, smaller)
        }
        assertEquals(expected = 0, actual = smaller.decodedPercentTriplets)
    }

    @Test
    fun chargesTripletsAndVisits() {
        val encoded = "%41"
        val exact = referenceWork(XmlReferenceLimits(maxSelectionVisits = 2))
        assertEquals(expected = "A", actual = XmlReferenceUri.decodeFragment(encoded, exact))
        assertEquals(expected = 1, actual = exact.decodedPercentTriplets)
        assertReferenceFailure(XmlReferenceRejection.SELECTION_LIMIT) { exact.selectionVisit() }
        val short = referenceWork(XmlReferenceLimits(maxSelectionVisits = 1))
        assertReferenceFailure(XmlReferenceRejection.SELECTION_LIMIT) {
            XmlReferenceUri.decodeFragment(encoded, short)
        }
        val cancellation = CancellationException("reference decoding stopped")
        val stopped =
            assertFailsWith<CancellationException> {
                XmlReferenceUri.decodeFragment(encoded, referenceWork { throw cancellation })
            }
        assertSame(expected = cancellation, actual = stopped)
    }

    @Test
    fun admitsCompletePointers() {
        val root = XmlParsedReference(XmlReferenceForm.XPOINTER_ROOT)
        assertEquals(expected = root, actual = describe("#xpointer( %2F%09)"))
        val target = XmlParsedReference(XmlReferenceForm.XPOINTER_ID, "a-b")
        for (uri in listOf("#xpointer(id('a-b'))", "#xpointer( id ( %22a-b%22 ) )")) {
            assertEquals(expected = target, actual = describe(uri))
        }
    }

    @Test
    fun rejectsMalformedPointers() {
        val fragments =
            listOf(
                "a:b",
                "bad:name:part(data)",
                "xpointer(/",
                "xpointer(/))",
                "xpointer(/)%20",
                "xpointer(id(a))",
                "xpointer(id('a))",
                "xpointer(id('a'x))",
                "xpointer(id(''))",
                "xpointer(^x)",
                "xpointer(^",
            )
        for (fragment in fragments) {
            assertReferenceFailure(malformed) { describe("#$fragment") }
        }
    }

    @Test
    fun separatesUnsupportedSchemes() {
        val fragments =
            listOf(
                "element(/1)",
                "p:custom(a^(b^))",
                "xpointer(/) xpointer(/)",
                "xpointer(^^)",
                "xpointer(//a)",
                "xpointer(foo())",
                "xpointer(id)",
                "xpointer(id('a b'))",
                "xpointer(id('a','b'))",
                "xpointer(id('a')/b)",
            )
        for (fragment in fragments) {
            assertReferenceFailure(unsupported) { describe("#$fragment") }
        }
    }

    private fun describe(uri: String): XmlParsedReference =
        XmlReferenceSelection.describe(present = true, value = uri, work = referenceWork())
}
