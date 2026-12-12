package kotlinxmlsigner.internal.xml

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val GENERIC_UTF16 = "UTF-16"

internal class XmlOctetInputTest {
    private val copyChunk = 4_096

    @Test
    fun boundsAndOwnsWireCopy() {
        for (size in listOf(0, copyChunk - 1, copyChunk, copyChunk + 1)) {
            val bytes = ByteArray(size) { it.toByte() }
            val original = bytes.copyOf()
            val owned = XmlOctetInput.snapshot(bytes, size) {}
            assertNotSame(illegal = bytes, actual = owned)
            bytes.fill(0)
            assertContentEquals(expected = original, actual = owned)
            if (size > 0) {
                assertXmlRejected(XmlRejection.INPUT_LIMIT) {
                    XmlOctetInput.snapshot(original, size - 1) {}
                }
            }
        }
    }

    @Test
    fun cancelsBeforeAndDuringCopy() {
        val bytes = ByteArray(copyChunk + 1)
        val cancel = CancellationException("snapshot cancelled")
        val early =
            assertFailsWith<CancellationException> {
                XmlOctetInput.snapshot(bytes, 0) { throw cancel }
            }
        assertSame(expected = cancel, actual = early)
        var checks = 0
        val beforeSecondChunk = 3
        val partial =
            assertFailsWith<CancellationException> {
                XmlOctetInput.snapshot(bytes, bytes.size) {
                    checks++
                    if (checks == beforeSecondChunk) throw cancel
                }
            }
        assertSame(expected = cancel, actual = partial)
    }

    @Test
    fun rejectsFourByteSignatures() {
        val unsupported =
            listOf(
                "0000feff",
                "fffe0000",
                "0000fffe",
                "feff0000",
                "0000003c",
                "3c000000",
                "00003c00",
                "003c0000",
            )
        for (hex in unsupported) {
            assertXmlRejected(XmlRejection.MALFORMED_XML) {
                XmlOctetFormat.detect(hex.hexToByteArray())
            }
        }
    }

    @Test
    fun matchesDeclaredEncoding() {
        val utf8 = setOf(null, "uTf-8")
        val big = setOf(null, GENERIC_UTF16, "utf-16be")
        val little = setOf(null, GENERIC_UTF16, "Utf-16LE")
        val admitted =
            mapOf(
                "" to utf8,
                "3c722f3e" to utf8,
                "efbbbf" to utf8,
                "feff" to big,
                "fffe" to little,
                "003c003f" to setOf("utf-16be"),
                "3c003f00" to setOf("Utf-16LE"),
            )
        val declarations = utf8 + big + little + "ISO-8859-1"
        for ((hex, supported) in admitted) {
            val format = XmlOctetFormat.detect(hex.hexToByteArray())
            for (name in declarations) {
                if (name in supported) {
                    format.requireDeclaration(name)
                } else {
                    assertXmlRejected(XmlRejection.MALFORMED_XML) {
                        format.requireDeclaration(name)
                    }
                }
            }
        }
    }

    @Test
    fun parsesDeclaredByteOrder() {
        val declaration = "<?xml version='1.0' encoding='UTF-16BE'?><r/>"
        val wire = bigEndianAscii(declaration)
        val root = readRoot(wire, XmlLimits())
        assertEquals(expected = "r", actual = root.name.localName)
        for (name in listOf(GENERIC_UTF16, "UTF-16LE", "UTF-8")) {
            val mismatched = declaration.replace(oldValue = "UTF-16BE", newValue = name)
            assertXmlRejected(XmlRejection.MALFORMED_XML) {
                readRoot(bigEndianAscii(mismatched), XmlLimits())
            }
        }
        assertXmlRejected(XmlRejection.MALFORMED_XML) {
            readRoot(bigEndianAscii("<?xml version='1.0'?><r/>"), XmlLimits())
        }
    }

    @Test
    fun boundsWireBeforeDecoding() {
        // XmlLimits applies independently to the snapshot and the decoded UTF-8 representation.
        val input = "\uFEFF" + "<r>\r\n</r>"
        val big = "feff003c0072003e000d000a003c002f0072003e".hexToByteArray()
        val little = "fffe3c0072003e000d000a003c002f0072003e00".hexToByteArray()
        val maximum = input.encodeToByteArray().size
        for (wire in listOf(big, little, input.encodeToByteArray())) {
            assertXmlRejected(XmlRejection.INPUT_LIMIT) {
                XmlOctetInput.snapshot(wire, wire.size - 1) {}
            }
            val owned = XmlOctetInput.snapshot(wire, wire.size) {}
            val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), XmlPhase.BASE)
            val root = readRoot(owned, XmlLimits(maxInputBytes = wire.size), frame)
            assertEquals(expected = listOf(XmlText("\n")), actual = root.children)
            assertEquals(expected = maximum.toLong(), actual = frame.budget.total(XmlCost.INPUT))
        }
    }

    @Test
    fun boundsUtf8AfterSnapshot() {
        val count = 10
        val hex = "feff003c0072003e" + "0800".repeat(count) + "003c002f0072003e"
        val wire = hex.hexToByteArray()
        val text = "\u0800".repeat(count)
        val maximum = ("\uFEFF<r>" + text + "</r>").encodeToByteArray().size
        val owned = XmlOctetInput.snapshot(wire, maximum - 1) {}
        assertXmlRejected(XmlRejection.INPUT_LIMIT) {
            readRoot(owned, XmlLimits(maxInputBytes = maximum - 1))
        }
        val root = readRoot(owned, XmlLimits(maxInputBytes = maximum))
        assertEquals(expected = listOf(XmlText(text)), actual = root.children)
    }

    private fun bigEndianAscii(text: String): ByteArray =
        ByteArray(text.length * 2) { index ->
            if (index % 2 == 0) 0 else text[index / 2].code.toByte()
        }

    private fun readRoot(
        wire: ByteArray,
        limits: XmlLimits,
        frame: XmlWorkFrame? = null,
    ): XmlElement {
        val document =
            XmlOctetInput.read(owned = wire, limits = limits, checkpoint = {}, frame = frame)
        return assertIs<XmlElement>(document.children.single())
    }
}
