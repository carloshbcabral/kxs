package kotlinxmlsigner.internal.xml

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkLimit
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy
import kotlinxmlsigner.internal.xmlwork.assertWorkLimit

internal fun assertXmlRejected(expected: XmlRejection, action: () -> Unit) {
    val failure = assertFailsWith<XmlProcessingException> { action() }
    assertEquals(expected = expected, actual = failure.reason)
    assertNull(failure.cause)
}

internal class XmlInputPreflightTest {
    private val limits = XmlLimits()
    private val phase = XmlPhase.REOPEN
    private val cost = XmlCost.INPUT
    private val supplementary = "\uD800\uDC00"

    @Test
    fun accountsBeforeNormalization() {
        val inside = "a\r\n" + "b\rc"
        val source = "\uFEFF<r>" + inside + "\uFEFF</r>\r"
        val normalized = listOf("<r>a", "b", "c\uFEFF</r>", "").joinToString("\n")
        val maximum = source.encodeToByteArray().size
        val exact = XmlLimits(maxInputBytes = maximum)
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults)
        val frame = XmlWorkFrame(budget, phase)
        val result =
            XmlInputPreflight.prepare(xml = source, limits = exact, checkpoint = {}, frame = frame)
        assertEquals(expected = normalized, actual = result)
        assertEquals(expected = maximum.toLong(), actual = budget.total(cost))
        assertXmlRejected(XmlRejection.INPUT_LIMIT) {
            XmlInputPreflight.prepare(source, XmlLimits(maxInputBytes = maximum - 1)) {}
        }
    }

    @Test
    fun observesScalarBoundaries() {
        val scalars =
            listOf(
                "\t",
                "\u0020",
                "\u007F",
                "\u0080",
                "\u07FF",
                "\u0800",
                "\uD7FF",
                "\uE000",
                "\uFFFD",
                supplementary,
                "\uDBFF\uDFFF",
            )
        for (scalar in scalars) {
            val xml = "<r>$scalar</r>"
            val exact = XmlLimits(maxInputBytes = xml.encodeToByteArray().size)
            val prepared = XmlInputPreflight.prepare(xml, exact) {}
            assertEquals(expected = xml, actual = prepared)
        }
        for (bad in listOf("\u0000", "\u001F", "\uD800", "\uDC00", "\uFFFE", "\uFFFF")) {
            assertXmlRejected(XmlRejection.INVALID_CHARACTER) {
                XmlInputPreflight.prepare("<r>$bad</r>", limits) {}
            }
        }
        assertXmlRejected(XmlRejection.INVALID_CHARACTER) {
            XmlInputPreflight.prepare("<r>\uD800", limits) {}
        }
    }

    @Test
    fun rejectsDeclarations() {
        val invalid =
            listOf(
                "",
                "encoding='utf-8'",
                "version='1.0' version='1.0'",
                "version='1.0' unknown='no'",
                "version='2.0'",
                "version=1.0",
                "version='1.&#48;'",
                "version='1.0'encoding='UTF-8'",
                "version='1.0' encoding='1UTF'",
                "version='1.0' standalone='YES'",
                "version='1.0' standalone='no' encoding='UTF-8'",
            )
        for (fields in invalid) {
            assertXmlRejected(XmlRejection.MALFORMED_XML) {
                XmlInputPreflight.prepare("<?xml $fields?><r/>", limits) {}
            }
        }
        assertXmlRejected(XmlRejection.UNSUPPORTED_XML_VERSION) {
            XmlInputPreflight.prepare("<?xml version='1.1'?><r/>", limits) {}
        }
    }

    @Test
    fun acceptsValidDeclarations() {
        for (flag in listOf("yes", "no")) {
            val xml = "<?xml version = '1.0' encoding='a-1._' standalone='$flag' ?><r/>"
            assertEquals(expected = xml, actual = XmlInputPreflight.prepare(xml, limits) {})
        }
    }

    @Test
    fun neverBillsPartialScalars() {
        val prefix = "<r>"
        val xml = prefix + supplementary + "</r>"
        val limit = prefix.length + supplementary.encodeToByteArray().size - 1
        val policy = XmlWorkPolicy(stage = mapOf((phase to cost) to limit.toLong()))
        val local = XmlWorkFrame(XmlWorkBudget(policy), phase)
        val restricted = XmlLimits(maxInputBytes = limit)
        assertXmlRejected(XmlRejection.INPUT_LIMIT) {
            XmlInputPreflight.prepare(
                xml = xml,
                limits = restricted,
                checkpoint = {},
                frame = local,
            )
        }
        assertEquals(expected = prefix.length.toLong(), actual = local.budget.total(cost))
        val stage = XmlWorkFrame(XmlWorkBudget(policy), phase)
        val failure =
            assertFailsWith<XmlWorkLimit> {
                XmlInputPreflight.prepare(
                    xml = xml,
                    limits = limits,
                    checkpoint = {},
                    frame = stage,
                )
            }
        failure.assertWorkLimit(phase, cost, isCumulative = false)
        assertEquals(expected = prefix.length.toLong(), actual = stage.budget.total(cost))
    }

    @Test
    fun retainsWorkOnCancellation() {
        val interval = 256
        val xml = "<r>" + "a".repeat(interval) + "</r>"
        val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), phase)
        val cancel = CancellationException("stop during validation")
        val stopped =
            assertFailsWith<CancellationException> {
                XmlInputPreflight.prepare(
                    xml = xml,
                    limits = limits,
                    checkpoint = { if (frame.budget.total(cost) > 0) throw cancel },
                    frame = frame,
                )
            }
        assertSame(expected = cancel, actual = stopped)
        assertEquals(expected = interval.toLong(), actual = frame.budget.total(cost))
    }

    @Test
    fun distinguishesNodeAndTreeWork() {
        val local = XmlLimits(maxNodes = 1)
        val policy = XmlWorkPolicy(aggregate = mapOf(XmlCost.TREE to 1L))
        val frame = XmlWorkFrame(XmlWorkBudget(policy), phase)
        val nodes = XmlReadBudget(local, {}, frame)
        nodes.countNode()
        assertXmlRejected(XmlRejection.NODE_LIMIT) { nodes.countNode() }
        val next = XmlWorkFrame(frame.budget, XmlPhase.COMPARE)
        val other = XmlReadBudget(local, {}, next)
        val over = assertFailsWith<XmlWorkLimit> { other.countNode() }
        over.assertWorkLimit(next.phase, XmlCost.TREE, isCumulative = true)
        assertEquals(expected = 1L, actual = frame.budget.total(XmlCost.TREE))
    }

    @Test
    fun countsTextInUtf16Units() {
        val local = XmlLimits(maxTextCharacters = supplementary.length + 1)
        val text = XmlReadBudget(local, {}, null)
        text.consumeText("x")
        text.consumeText(supplementary)
        assertXmlRejected(XmlRejection.TEXT_LIMIT) { text.consumeText("y") }
        val invalid = XmlReadBudget(limits, {}, null)
        assertXmlRejected(XmlRejection.INVALID_CHARACTER) { invalid.consumeText("\uFFFF") }
    }
}
