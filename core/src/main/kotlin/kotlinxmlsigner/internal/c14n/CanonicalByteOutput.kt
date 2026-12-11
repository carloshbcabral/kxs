package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Bounded UTF-8 output with no externally observable partial result. */
internal class CanonicalByteOutput(
    private val maximum: Int,
    private val checkpoint: () -> Unit,
    private val workFrame: XmlWorkFrame?,
) {
    private var storage: ByteArray =
        ByteArray(maximum.coerceIn(minimumValue = 0, maximumValue = CHUNK_UNITS))
    private var size: Int = 0

    init {
        require(maximum >= 0) { "maxOutputBytes must be non-negative." }
    }

    constructor(maximum: Int, checkpoint: () -> Unit) : this(maximum, checkpoint, null)

    fun raw(value: String): Unit {
        chunks(value) { start, end ->
            validateCharacters(value = value, start = start, end = end)
            append(
                value.encodeToByteArray(
                    startIndex = start,
                    endIndex = end,
                    throwOnInvalidSequence = true,
                ),
            )
        }
    }

    fun text(value: String): Unit {
        chunks(value) { start, end ->
            append(
                CanonicalCharacters.text(
                    value.substring(startIndex = start, endIndex = end),
                    maximum - size,
                ),
            )
        }
    }

    fun attribute(value: String): Unit {
        chunks(value) { start, end ->
            append(
                CanonicalCharacters.attribute(
                    value.substring(startIndex = start, endIndex = end),
                    maximum - size,
                ),
            )
        }
    }

    fun result(): ByteArray {
        checkpoint()
        return storage.copyOf(size)
    }

    private fun chunks(value: String, action: (Int, Int) -> Unit): Unit {
        var start = 0
        while (start < value.length) {
            checkpoint()
            var end = start + minOf(a = CHUNK_UNITS, b = value.length - start)
            if (end < value.length && value[end - 1] in '\uD800'..'\uDBFF') end += 1
            action(start, end)
            start = end
        }
    }

    private fun append(bytes: ByteArray): Unit {
        if (bytes.size > maximum - size) throw CanonicalOutputLimitExceeded()
        workFrame?.canonical(bytes.size)
        val required = size + bytes.size
        if (required > storage.size) {
            val grown =
                if (storage.size > maximum / 2) maximum else maxOf(a = 1, b = storage.size * 2)
            storage = storage.copyOf(maxOf(a = required, b = grown))
        }
        bytes.copyInto(destination = storage, destinationOffset = size)
        size = required
    }

    private fun validateCharacters(value: String, start: Int, end: Int): Unit {
        var index = start
        while (index < end) {
            index += scalarWidth(value = value, index = index, end = end)
        }
    }

    private fun scalarWidth(value: String, index: Int, end: Int): Int {
        val character = value[index]
        if (character in '\uD800'..'\uDBFF') {
            if (index + 1 >= end || value[index + 1] !in '\uDC00'..'\uDFFF') {
                throw InvalidUnicodeSequence()
            }
            return 2
        }
        validateStandalone(character)
        return 1
    }

    private fun validateStandalone(character: Char): Unit {
        if (character in '\uDC00'..'\uDFFF') throw InvalidUnicodeSequence()
        if (isForbiddenCharacter(character)) throw InvalidXmlCharacter()
    }

    private fun isForbiddenCharacter(character: Char): Boolean =
        when (character) {
            '\t',
            '\n',
            '\r' -> false
            '\uFFFE',
            '\uFFFF' -> true
            else -> character.code < SPACE_CODE_POINT
        }

    private companion object {
        const val CHUNK_UNITS: Int = 1024
        const val SPACE_CODE_POINT: Int = 0x20
    }
}
