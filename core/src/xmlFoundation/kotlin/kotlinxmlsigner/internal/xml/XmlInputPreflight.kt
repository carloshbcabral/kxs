package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Checks input Unicode/UTF8 size before normalization or parser allocation. */
internal object XmlInputPreflight {
    private const val CHECKPOINT_INTERVAL: Int = 256
    private const val ASCII_MAX: Int = 0x7F
    private const val TWO_BYTE_MAX: Int = 0x7FF
    private const val BMP_MAX: Int = 0xFFFF
    private const val THREE_BYTES: Int = 3
    private const val FOUR_BYTES: Int = 4
    private val xmlRanges: List<IntRange> = listOf(0x20..0xD7FF, 0xE000..0xFFFD, 0x10000..0x10FFFF)
    private val xmlWhitespace: Set<Int> = setOf(9, 10, 13)

    fun prepare(xml: String, limits: XmlLimits, checkpoint: () -> Unit): String =
        prepare(xml = xml, limits = limits, checkpoint = checkpoint, frame = null)

    fun prepare(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        frame: XmlWorkFrame?,
    ): String {
        validateCharacters(
            xml = xml,
            maximum = limits.maxInputBytes,
            checkpoint = checkpoint,
            frame = frame,
        )
        val normalized = normalizeLines(xml, checkpoint)
        XmlLexicalGuard(normalized, limits, checkpoint).validate()
        return normalized
    }

    fun isXmlCharacter(scalar: Int): Boolean =
        scalar in xmlWhitespace || xmlRanges.any { range -> scalar in range }

    private fun validateCharacters(
        xml: String,
        maximum: Int,
        checkpoint: () -> Unit,
        frame: XmlWorkFrame?,
    ) {
        var index = 0
        var bytes = 0
        var lastCheckpoint = -CHECKPOINT_INTERVAL
        while (index < xml.length) {
            if (index - lastCheckpoint >= CHECKPOINT_INTERVAL) {
                checkpoint()
                lastCheckpoint = index
            }
            validateSurrogate(xml, index)
            val scalar = xml.xmlCodePointAt(index)
            if (!isXmlCharacter(scalar)) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            }
            val additional = utf8Width(scalar)
            if (additional > maximum - bytes) throw XmlProcessingException(XmlRejection.INPUT_LIMIT)
            frame?.input(additional)
            bytes += additional
            index += xmlCodePointWidth(scalar)
        }
        checkpoint()
    }

    private fun validateSurrogate(xml: String, index: Int) {
        val unit = xml[index]
        if (unit.isLowSurrogate()) throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
        val isMissingPair = index + 1 == xml.length || !xml[index + 1].isLowSurrogate()
        if (unit.isHighSurrogate() && isMissingPair) {
            throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
        }
    }

    private fun utf8Width(scalar: Int): Int =
        when {
            scalar <= ASCII_MAX -> 1
            scalar <= TWO_BYTE_MAX -> 2
            scalar <= BMP_MAX -> THREE_BYTES
            else -> FOUR_BYTES
        }

    private fun normalizeLines(xml: String, checkpoint: () -> Unit): String {
        val start = if (xml.startsWith('\uFEFF')) 1 else 0
        val output = StringBuilder(xml.length - start)
        var index = start
        var lastCheckpoint = start - CHECKPOINT_INTERVAL
        while (index < xml.length) {
            if (index - lastCheckpoint >= CHECKPOINT_INTERVAL) {
                checkpoint()
                lastCheckpoint = index
            }
            val character = xml[index++]
            if (character == '\r') {
                output.append('\n')
                if (index < xml.length && xml[index] == '\n') index++
            } else {
                output.append(character)
            }
        }
        return output.toString()
    }
}
