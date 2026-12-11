package kotlinxmlsigner.internal.soap

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64

private const val HEX_BASE = 16
private const val ASCII_MAX = 127
private val encodedWord = Regex("""=\?([^? \t]+)\?([bBqQ])\?([^? \t]+)\?=""")
private val whitespace = Regex("[ \t]+")

internal fun decodeDescription(value: String): String = buildString {
    var cursor = 0
    var hasPriorWord = false
    for (word in encodedWord.findAll(value)) {
        val between = value.substring(startIndex = cursor, endIndex = word.range.first)
        if (between.contains("=?")) unsupportedCompleteHeader()
        if (!hasPriorWord || !whitespace.matches(between)) append(between)
        val payload = word.groupValues[3]
        val bytes =
            if (word.groupValues[2].equals("B", ignoreCase = true)) {
                decodeDescriptionBase64(payload)
            } else {
                decodeMimeOctets(payload.replace(oldChar = '_', newChar = ' '), marker = '=')
            }
        append(decodeText(bytes = bytes, charset = word.groupValues[1]))
        cursor = word.range.last + 1
        hasPriorWord = true
    }
    val trailing = value.substring(cursor)
    if (trailing.contains("=?")) unsupportedCompleteHeader()
    append(trailing)
}

internal fun decodeExtendedParameter(value: String): String {
    val first = value.indexOf('\'')
    val second = value.indexOf('\'', startIndex = first + 1)
    if (first <= 0 || second <= first) unsupportedCompleteHeader()
    val charset = value.substring(startIndex = 0, endIndex = first)
    return decodeText(
        bytes = decodeMimeOctets(value.substring(second + 1), marker = '%'),
        charset = charset,
    )
}

private fun decodeDescriptionBase64(value: String): ByteArray =
    try {
        Base64.getDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        unsupportedCompleteHeader()
    }

private fun decodeMimeOctets(value: String, marker: Char): ByteArray {
    val output = ByteArray(value.length)
    var source = 0
    var target = 0
    while (source < value.length) {
        val symbol = value[source++]
        if (symbol == marker) {
            if (value.length - source < 2) unsupportedCompleteHeader()
            val high = value[source++].digitToIntOrNull(HEX_BASE) ?: unsupportedCompleteHeader()
            val low = value[source++].digitToIntOrNull(HEX_BASE) ?: unsupportedCompleteHeader()
            output[target++] = (high * HEX_BASE + low).toByte()
        } else {
            if (symbol.code > ASCII_MAX) unsupportedCompleteHeader()
            output[target++] = symbol.code.toByte()
        }
    }
    return output.copyOf(target)
}

private fun decodeText(bytes: ByteArray, charset: String): String {
    val encoding =
        when (charset.lowercase()) {
            "utf-8" -> Charsets.UTF_8
            "us-ascii" -> Charsets.US_ASCII
            "iso-8859-1" -> Charsets.ISO_8859_1
            else -> unsupportedCompleteHeader()
        }
    return try {
        val text =
            encoding
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        if (text.any { it.isISOControl() && it != '\t' }) unsupportedCompleteHeader()
        text
    } catch (_: CharacterCodingException) {
        unsupportedCompleteHeader()
    }
}
