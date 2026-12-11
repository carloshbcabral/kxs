package kotlinxmlsigner.internal.asic

import java.net.URI
import java.net.URISyntaxException
import java.nio.charset.CharacterCodingException

private const val MAX_NAME_CHARACTERS = 1_024
private const val MAX_REFERENCE_CHARACTERS = MAX_NAME_CHARACTERS * 12
private const val HEXADECIMAL = 16
private const val ESCAPE_LENGTH = 3

internal fun requireAsicPath(path: String, rejection: AsicPackageRejection) {
    if (path.length !in 1..MAX_NAME_CHARACTERS) rejectAsic(rejection)
    val hasInvalidSegment = path.split('/').any { it.isEmpty() || it == "." || it == ".." }
    val hasInvalidCharacter = path.any { it == '\\' || it.isISOControl() }
    if (hasInvalidSegment || hasInvalidCharacter) {
        rejectAsic(rejection)
    }
    try {
        path.encodeToByteArray(throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        rejectAsic(rejection)
    }
}

/** Resolves URI syntax at the package root, leaving signature-local fragments to the XML layer. */
internal fun asicReferenceName(reference: String): String {
    if (reference.length !in 1..MAX_REFERENCE_CHARACTERS) invalidReference()
    val uri =
        try {
            URI(reference)
        } catch (_: URISyntaxException) {
            invalidReference()
        }
    val hasExternalOrigin = uri.isAbsolute || uri.rawAuthority != null || reference.startsWith("//")
    val hasAdditionalComponent = uri.rawQuery != null || uri.rawFragment != null
    if (hasExternalOrigin || hasAdditionalComponent) {
        invalidReference()
    }
    val rawPath = uri.rawPath ?: invalidReference()
    val name =
        rawPath.removePrefix("/").split('/').joinToString("/") { segment ->
            val decoded = decodeUtf8Escapes(segment)
            if ('/' in decoded) invalidReference()
            decoded
        }
    requireAsicPath(name, AsicPackageRejection.INVALID_REFERENCE)
    return name
}

private fun decodeUtf8Escapes(segment: String): String = buildString {
    var offset = 0
    while (offset < segment.length) {
        if (segment[offset] != '%') {
            append(segment[offset++])
            continue
        }
        var end = offset
        do {
            end += ESCAPE_LENGTH
        } while (end < segment.length && segment[end] == '%')
        val escaped = ByteArray((end - offset) / ESCAPE_LENGTH)
        var count = 0
        do {
            val upper = segment[offset + 1].digitToInt(HEXADECIMAL)
            val lower = segment[offset + 2].digitToInt(HEXADECIMAL)
            escaped[count++] = (upper * HEXADECIMAL + lower).toByte()
            offset += ESCAPE_LENGTH
        } while (offset < end)
        try {
            append(escaped.decodeToString(endIndex = count, throwOnInvalidSequence = true))
        } catch (_: CharacterCodingException) {
            invalidReference()
        }
    }
}

private fun invalidReference(): Nothing = rejectAsic(AsicPackageRejection.INVALID_REFERENCE)
