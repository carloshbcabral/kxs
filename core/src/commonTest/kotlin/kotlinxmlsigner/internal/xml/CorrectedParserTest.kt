package kotlinxmlsigner.internal.xml

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import nl.adaptivity.xmlutil.EventType
import nl.adaptivity.xmlutil.XmlException
import nl.adaptivity.xmlutil.xmlStreaming

internal class CorrectedParserTest {
    private val limits = XmlLimits()

    @Test
    fun preservesSupplementaryNames() {
        // Canonical document D24 and raw parser S15 exercise U+10000 in two name positions.
        assertCanonical(xml = "<\uD800\uDC00/>", expected = "<\uD800\uDC00></\uD800\uDC00>")
        assertCanonical(
            xml = "<?xml\uD800\uDC00 data?><r/>",
            expected = "<?xml\uD800\uDC00 data?>\n<r></r>",
        )
    }

    @Test
    fun distinguishesXmlInstructions() {
        // Raw parser B07 and L04. An XML declaration is omitted, an instruction is preserved.
        assertCanonical(xml = "<?xmlé data?><r/>", expected = "<?xmlé data?>\n<r></r>")
        assertCanonical(
            xml = "<?xml version='1.0'?><?xml\u037F data?><r/>",
            expected = "<?xml\u037F data?>\n<r></r>",
        )
    }

    @Test
    fun rejectsInvalidTarget() {
        // Raw parser L02 is adjacent to the valid U+037F name boundary in L04.
        assertMalformed("<?xml version='1.0'?><?xml\u037E data?><r/>")
    }

    @Test
    fun rejectsLeadingColons() {
        // Raw parser Q07 and Q08 cover both element and attribute names.
        assertMalformed("<:r/>")
        assertMalformed("<r :a='v'/>")
    }

    private fun assertCanonical(xml: String, expected: String) {
        val document = SecureXmlReader.read(xml, limits) {}
        val canonical =
            CanonicalDocumentWriter.write(
                document = document,
                includeComments = false,
                maxOutputBytes = limits.maxOutputBytes,
                checkpoint = {},
            )
        assertContentEquals(expected = expected.encodeToByteArray(), actual = canonical)
    }

    private fun assertMalformed(xml: String) {
        val failure =
            assertFailsWith<XmlProcessingException> { SecureXmlReader.read(xml, limits) {} }
        assertEquals(expected = XmlRejection.MALFORMED_XML, actual = failure.reason)

        // Preflight can reject a malformed name before the corrected parser sees it.
        // Revisit when XmlReader supports AutoCloseable.use on every native target.
        // The JVM analyzer sees Closeable, but Windows Native requires explicit close.
        @Suppress("detekt.MissingUseCall")
        val reader = xmlStreaming.newGenericReader(xml, expandEntities = false)
        try {
            assertFailsWith<XmlException> {
                while (reader.hasNext()) {
                    if (reader.next() == EventType.END_DOCUMENT) break
                }
            }
        } finally {
            reader.close()
        }
    }
}
