package kotlinxmlsigner.internal.xml

private const val ASCII_MAX: Int = 0x7F
private const val TWO_BYTE_MAX: Int = 0x7FF
private const val THREE_BYTES: Int = 3
private const val FOUR_BYTES: Int = 4

/** Measures strict UTF-8 length from UTF-16 before allocating encoded bytes. */
internal inline fun measureXmlUtf8Bytes(
    text: String,
    maximum: Int,
    checkpoint: () -> Unit,
    rejectLimit: () -> Nothing,
    rejectMalformed: () -> Nothing,
): Int {
    var bytes = 0
    var index = 0
    while (index < text.length) {
        checkpoint()
        val character = text[index]
        val isPair = character.isHighSurrogate()
        val isMissingPair =
            isPair && (index + 1 == text.length || !text[index + 1].isLowSurrogate())
        if (character.isLowSurrogate() || isMissingPair) rejectMalformed()
        val width =
            when {
                isPair -> FOUR_BYTES
                character.code <= ASCII_MAX -> 1
                character.code <= TWO_BYTE_MAX -> 2
                else -> THREE_BYTES
            }
        if (width > maximum - bytes) rejectLimit()
        bytes += width
        index += if (isPair) 2 else 1
    }
    return bytes
}
