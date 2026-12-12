package kotlinxmlsigner.internal.xml

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlinxmlsigner.XmlRejection

internal class XmlWireEncodingTest {
    private val chunkUnits = 2_048
    private val ascii = "a".repeat(chunkUnits)
    private val utf8 = XmlWireEncoding.UTF8

    @Test
    fun retainsInitialBom() {
        for (encoding in XmlWireEncoding.entries) {
            assertEquals(expected = "", actual = encoding.decode(byteArrayOf()) {})
        }
        val expected = "\uFEFF" + "\uD83D\uDE00"
        val wires =
            mapOf(
                utf8 to "efbbbff09f9880",
                XmlWireEncoding.UTF16_BE to "feffd83dde00",
                XmlWireEncoding.UTF16_LE to "fffe3dd800de",
            )
        for ((encoding, hex) in wires) {
            assertEquals(expected = expected, actual = encoding.decode(hex.hexToByteArray()) {})
        }
    }

    @Test
    fun acceptsPendingScalars() {
        val tails =
            mapOf(
                "7f" to "\u007F",
                "c280" to "\u0080",
                "e0a080" to "\u0800",
                "e18080" to "\u1000",
                "ed9fbf" to "\uD7FF",
                "f0908080" to "\uD800\uDC00",
                "f48fbfbf" to "\uDBFF\uDFFF",
            )
        for ((hex, text) in tails) {
            val wire = ascii.encodeToByteArray() + hex.hexToByteArray()
            assertEquals(expected = ascii + text, actual = utf8.decode(wire) {}, message = hex)
        }
        val split = ascii.dropLast(1) + "\uD83D\uDE00x"
        assertEquals(expected = split, actual = utf8.decode(split.encodeToByteArray()) {})
    }

    @Test
    fun rejectsImpossiblePrefixes() {
        // A pending scalar is inspected before yielding to the next chunk.
        val impossible =
            listOf(
                "80",
                "c080",
                "c180",
                "c2",
                "e09f80",
                "e1c080",
                "f08f8080",
                "f1900080",
                "f4908080",
                "f5808080",
                "f09f98",
            )
        for (hex in impossible) {
            val wire = ascii.encodeToByteArray() + hex.hexToByteArray()
            rejectFirstChunk(utf8, wire)
        }
    }

    @Test
    fun validatesDeferredContinuation() {
        // A malformed final continuation is deferred until the scalar can fit.
        val cancel = CancellationException("next decode chunk")
        for (hex in listOf("c200", "e0a000", "f0908000")) {
            val wire = ascii.encodeToByteArray() + hex.hexToByteArray()
            var checks = 0
            val stopped =
                assertFailsWith<CancellationException> {
                    utf8.decode(wire) {
                        checks++
                        if (checks == 2) throw cancel
                    }
                }
            assertSame(expected = cancel, actual = stopped)
            assertXmlRejected(XmlRejection.MALFORMED_XML) { utf8.decode(wire) {} }
        }
    }

    @Test
    fun rejectsPendingSurrogates() {
        for (hex in listOf("eda080", "edbfbf")) {
            val wire = ascii.encodeToByteArray() + hex.hexToByteArray()
            assertXmlRejected(XmlRejection.MALFORMED_XML) { utf8.decode(wire) {} }
        }
    }

    @Test
    fun rejectsInvalidUtf8InChunk() {
        for (hex in listOf("bf", "c0af", "e08080", "eda080", "f4908080", "e282", "f09f")) {
            rejectFirstChunk(utf8, hex.hexToByteArray())
        }
    }

    @Test
    fun preservesUtf16Pairs() {
        val prefix = ascii.dropLast(1)
        val expected = prefix + "\uD83D\uDE00a"
        val big = ("0061".repeat(prefix.length) + "d83dde000061").hexToByteArray()
        val little = ("6100".repeat(prefix.length) + "3dd800de6100").hexToByteArray()
        assertEquals(expected = expected, actual = XmlWireEncoding.UTF16_BE.decode(big) {})
        assertEquals(expected = expected, actual = XmlWireEncoding.UTF16_LE.decode(little) {})
    }

    @Test
    fun rejectsBrokenUtf16Units() {
        val prefix = "0061".repeat(chunkUnits - 1)
        for (hex in listOf("00", "dc00", "d800", "d800dc", "d8000061")) {
            rejectFirstChunk(XmlWireEncoding.UTF16_BE, (prefix + hex).hexToByteArray())
        }
        for (hex in listOf("61", "00dc", "00d8", "00d800", "00d86100")) {
            rejectFirstChunk(XmlWireEncoding.UTF16_LE, hex.hexToByteArray())
        }
    }

    private fun rejectFirstChunk(encoding: XmlWireEncoding, wire: ByteArray) {
        var checks = 0
        assertXmlRejected(XmlRejection.MALFORMED_XML) { encoding.decode(wire) { checks++ } }
        assertEquals(expected = 1, actual = checks)
    }
}
