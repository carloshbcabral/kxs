package kotlinxmlsigner.internal.c14n

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkLimit
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val CHUNK = 1024
private const val PAIR = "\uD800\uDC00"

private fun output(limit: Int, frame: XmlWorkFrame? = null, checkpoint: () -> Unit = {}) =
    AttachmentByteOutput(maximum = limit, checkpoint = checkpoint, workFrame = frame)

private fun assertExact(
    input: String,
    spelling: String,
    append: AttachmentByteOutput.(String) -> Unit,
) {
    val bytes = spelling.encodeToByteArray()
    val writer = output(bytes.size)
    writer.append(input)
    assertEquals(expected = bytes.size, actual = writer.written)
    assertContentEquals(expected = bytes, actual = writer.result())
    assertFailsWith<CanonicalOutputLimitExceeded> { output(bytes.lastIndex).append(input) }
}

internal class AttachmentByteOutputTest {
    @Test
    fun emptyOutput() {
        assertFailsWith<IllegalArgumentException> { output(-1) }
        val writer = output(0)
        writer.raw("")
        writer.text("")
        writer.attribute("")
        assertContentEquals(expected = byteArrayOf(), actual = writer.result())
        assertFailsWith<CanonicalOutputLimitExceeded> { writer.raw("x") }
        assertEquals(expected = 0, actual = writer.written)
    }

    @Test
    fun escapesByContext() {
        val leading = " \t\n"
        val source = "$leading\r&<>\"'é€" + PAIR
        val text = "$leading&#xD;&amp;&lt;&gt;\"'é€" + PAIR
        val attribute = " &#x9;&#xA;&#xD;&amp;&lt;>&quot;'é€" + PAIR
        assertExact(input = source, spelling = source, append = AttachmentByteOutput::raw)
        assertExact(input = source, spelling = text, append = AttachmentByteOutput::text)
        assertExact(input = source, spelling = attribute, append = AttachmentByteOutput::attribute)
    }

    @Test
    fun keepsScalarsAtChunkEdges() {
        for (position in listOf(CHUNK - 2, CHUNK - 1, CHUNK, 2 * CHUNK - 1)) {
            val start = "a".repeat(position) + PAIR
            val input = start + "&\""
            assertExact(input = input, spelling = input, append = AttachmentByteOutput::raw)
            assertExact(
                input = input,
                spelling = start + "&amp;\"",
                append = AttachmentByteOutput::text,
            )
            assertExact(
                input = input,
                spelling = start + "&amp;&quot;",
                append = AttachmentByteOutput::attribute,
            )
        }
    }

    @Test
    fun ownsExpandedOutput() {
        val prefix = "é".repeat(CHUNK)
        val text = "<".repeat(CHUNK)
        val attribute = "\"".repeat(CHUNK)
        val expected = (prefix + "&lt;".repeat(CHUNK) + "&quot;".repeat(CHUNK)).encodeToByteArray()
        val writer = output(expected.size)
        writer.raw(prefix)
        val first = writer.result()
        writer.text(text)
        writer.attribute(attribute)
        assertContentEquals(expected = prefix.encodeToByteArray(), actual = first)
        val complete = writer.result()
        assertContentEquals(expected = expected, actual = complete)
        complete.fill(0)
        assertContentEquals(expected = expected, actual = writer.result())
        assertFailsWith<CanonicalOutputLimitExceeded> { writer.attribute("a") }
        assertEquals(expected = expected.size, actual = writer.written)
    }

    @Test
    fun distinguishesInvalidInput() {
        val edge = "a".repeat(CHUNK - 1)
        val malformed =
            listOf("\uD800", "\uDFFF", "\uD800x", "\uD800\uDBFF", edge + "\uDBFFx", edge + "\uD800")
        val forbidden = listOf("\u0000", "\u0001", "\u000B", "\u001F", "\uFFFE", "\uFFFF")
        for (append in
            listOf(
                AttachmentByteOutput::raw,
                AttachmentByteOutput::text,
                AttachmentByteOutput::attribute,
            )) {
            for (value in malformed) {
                val writer = output(2 * CHUNK)
                assertFailsWith<InvalidUnicodeSequence> { append(writer, value) }
                assertEquals(expected = 0, actual = writer.written)
            }
            for (value in forbidden) {
                val writer = output(CHUNK)
                assertFailsWith<InvalidXmlCharacter> { append(writer, value) }
                assertEquals(expected = 0, actual = writer.written)
            }
        }
    }

    @Test
    fun checksLocalLimitBeforeBilling() {
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults)
        val frame = XmlWorkFrame(budget, XmlPhase.ATTACH)
        val writer = output(CHUNK + 1, frame)
        writer.raw("x".repeat(CHUNK))
        assertFailsWith<CanonicalOutputLimitExceeded> { writer.raw("é") }
        assertFailsWith<CanonicalOutputLimitExceeded> { writer.text(">") }
        assertFailsWith<CanonicalOutputLimitExceeded> { writer.attribute("\t") }
        assertEquals(expected = CHUNK, actual = writer.written)
        assertEquals(expected = CHUNK.toLong(), actual = budget.total(XmlCost.OUTPUT))
        writer.raw("!")
        assertEquals(expected = CHUNK.toLong() + 1, actual = budget.total(XmlCost.OUTPUT))
    }

    @Test
    fun billsExpandedBytes() {
        val prefix = "a".repeat(CHUNK - 1) + PAIR
        val expected = (prefix + "&amp;").encodeToByteArray()
        val amount = expected.size.toLong()
        for (limit in listOf(amount, amount - 1)) {
            val policy = XmlWorkPolicy(stage = mapOf((XmlPhase.ATTACH to XmlCost.OUTPUT) to limit))
            val frame = XmlWorkFrame(XmlWorkBudget(policy), XmlPhase.ATTACH)
            val writer = output(expected.size, frame)
            if (limit == amount) {
                writer.text(prefix + "&")
                assertContentEquals(expected = expected, actual = writer.result())
                assertEquals(expected = amount, actual = frame.budget.total(XmlCost.OUTPUT))
            } else {
                val failure = assertFailsWith<XmlWorkLimit> { writer.text(prefix + "&") }
                assertFalse(failure.isCumulative)
                assertEquals(expected = XmlPhase.ATTACH, actual = failure.phase)
                assertEquals(expected = XmlCost.OUTPUT, actual = failure.cost)
                assertEquals(expected = prefix.encodeToByteArray().size, actual = writer.written)
                assertEquals(
                    expected = writer.written.toLong(),
                    actual = frame.budget.total(XmlCost.OUTPUT),
                )
            }
        }
    }

    @Test
    fun cancelsAtChunkAndCopy() {
        val cancelled = CancellationException("Stop output")
        val prefix = "x".repeat(CHUNK - 1) + PAIR
        var calls = 0
        val writer = output(2 * CHUNK) { if (++calls == 2) throw cancelled }
        val failure = assertFailsWith<CancellationException> { writer.raw(prefix + "y") }
        assertSame(expected = cancelled, actual = failure)
        assertEquals(expected = prefix.encodeToByteArray().size, actual = writer.written)

        var isStopped = false
        val complete = output(1) { if (isStopped) throw cancelled }
        complete.raw("z")
        isStopped = true
        val finalFailure = assertFailsWith<CancellationException> { complete.result() }
        assertSame(expected = cancelled, actual = finalFailure)
    }
}
