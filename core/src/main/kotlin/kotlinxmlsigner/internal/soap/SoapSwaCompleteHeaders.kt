package kotlinxmlsigner.internal.soap

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

private const val CONTENT_DESCRIPTION = "content-description"
private const val CONTENT_DISPOSITION = "content-disposition"
private const val CONTENT_ID = "content-id"
private const val CONTENT_LOCATION = "content-location"
private const val CONTENT_TYPE = "content-type"
private const val CRLF = "\r\n"
private const val DEFAULT_MIME_TYPE = """text/plain;charset="us-ascii""""
private val dispositionTokens = Regex("[A-Za-z0-9!#$%&'+.^_-]+")
private val parameterPattern =
    Regex("""([A-Za-z0-9_*-]+)=(?:"((?:\\[ -~]|[^"\\])*)"|([A-Za-z0-9!#$%&'+.^_-]+))(?=;|$)""")
private val typeParameters = setOf("charset", "name")
private val dispositionParameters =
    setOf("filename", "creation-date", "modification-date", "read-date", "size")

/** Exact owned unfolded values from the MIME parser, selected during signature validation. */
internal class SoapSwaCompleteHeaders(values: Map<String, String>) : SoapSwaHeaders {
    private val headers = values.toMap()

    override fun canonicalize(contentId: String, limit: Int): ByteArray {
        val receivedId = headers[CONTENT_ID]?.let(::structuredMimeValue)
        if (receivedId != contentId) unsupportedCompleteHeader()
        val result = buildString {
            headers[CONTENT_DESCRIPTION]?.let { raw ->
                val description = decodeDescription(stripMimeFolding(raw, preserveSpaces = true))
                appendCanonical(name = "Content-Description", value = description)
            }
            headers[CONTENT_DISPOSITION]?.let { raw ->
                appendCanonical(
                    name = "Content-Disposition",
                    value = canonicalParameterized(raw, isDisposition = true),
                )
            }
            appendCanonical(name = "Content-ID", value = contentId)
            headers[CONTENT_LOCATION]?.let { raw ->
                appendCanonical(name = "Content-Location", value = canonicalLocation(raw))
            }
            val type =
                headers[CONTENT_TYPE]?.let { canonicalParameterized(it, isDisposition = false) }
                    ?: DEFAULT_MIME_TYPE
            appendCanonical(name = "Content-Type", value = type)
            append(CRLF)
        }
            .encodeToByteArray()
        if (result.size > limit) rejectSignature(SignatureRejection.RESOURCE_BYTES_LIMIT)
        return result
    }
}

private fun StringBuilder.appendCanonical(name: String, value: String) {
    append(name).append(':').append(value.trimEnd(' ', '\t')).append(CRLF)
}

private fun canonicalLocation(value: String): String {
    val uri = structuredMimeValue(value)
    if (uri.isEmpty()) unsupportedCompleteHeader()
    try {
        URI(uri)
    } catch (_: URISyntaxException) {
        unsupportedCompleteHeader()
    }
    return uri
}

private fun canonicalParameterized(value: String, isDisposition: Boolean): String {
    val unfolded = structuredMimeValue(value)
    val first = unfolded.substringBefore(';')
    if (isDisposition && !dispositionTokens.matches(first)) unsupportedCompleteHeader()
    if (!isDisposition) readMultipartType(first)
    val permitted = if (isDisposition) dispositionParameters else typeParameters
    val params = readCanonicalParameters(unfolded, first.length, permitted)
    return buildString {
        append(first.lowercase())
        for ((key, text) in params.toSortedMap()) {
            append(';').append(key).append("=\"")
            for (symbol in text) {
                if (symbol == '"' || symbol == '\\') append('\\')
                append(symbol)
            }
            append('"')
        }
    }
}

private fun readCanonicalParameters(
    value: String,
    begin: Int,
    permitted: Set<String>,
): Map<String, String> {
    val result = HashMap<String, String>()
    var index = begin
    while (index < value.length) {
        val match = parameterPattern.matchAt(value, index + 1) ?: unsupportedCompleteHeader()
        val name = match.groupValues[1].lowercase()
        val base = name.removeSuffix("*")
        if (base !in permitted || (name != base && base !in setOf("filename", "name"))) {
            unsupportedCompleteHeader()
        }
        val raw = match.groups[2]?.run { unquoteParameter(this.value) } ?: match.groupValues[3]
        val decoded = if (name == base) raw else decodeExtendedParameter(raw)
        val canonical = if (base == "charset") decoded.lowercase() else decoded
        if (result.put(base, canonical) != null) unsupportedCompleteHeader()
        index = match.range.last + 1
    }
    return result
}

private fun unquoteParameter(value: String): String = buildString {
    var isEscaped = false
    for (symbol in value) {
        if (isEscaped || symbol != '\\') {
            append(symbol)
            isEscaped = false
        } else {
            isEscaped = true
        }
    }
}

internal fun structuredMimeValue(value: String): String =
    stripMimeFolding(value, preserveSpaces = false)

private fun stripMimeFolding(value: String, preserveSpaces: Boolean): String = buildString {
    val cursor = MimeValueCursor(preserveSpaces)
    for (symbol in value) cursor.consume(symbol, this)
    cursor.finish()
}

private class MimeValueCursor(private val isSpacePreserved: Boolean) {
    private var isQuoted = false
    private var isEscaped = false
    private var commentDepth = 0

    fun consume(symbol: Char, output: StringBuilder) {
        if (isEscaped) {
            if (commentDepth == 0) output.append(symbol)
            isEscaped = false
        } else if (commentDepth > 0) {
            consumeComment(symbol)
        } else {
            consumeValue(symbol = symbol, output = output)
        }
    }

    private fun consumeComment(symbol: Char) {
        when (symbol) {
            '\\' -> isEscaped = true
            '(' -> commentDepth++
            ')' -> commentDepth--
        }
    }

    private fun consumeValue(symbol: Char, output: StringBuilder) {
        if (isQuoted) {
            if (symbol == '\\') isEscaped = true
            if (symbol == '"') isQuoted = false
            output.append(symbol)
            return
        }
        when (symbol) {
            '(' -> {
                commentDepth++
            }
            ')' -> {
                unsupportedCompleteHeader()
            }
            '"' -> {
                isQuoted = !isSpacePreserved
                output.append(symbol)
            }
            else -> {
                if (isSpacePreserved || symbol !in " \t") output.append(symbol)
            }
        }
    }

    fun finish() {
        if (isQuoted || isEscaped || commentDepth != 0) unsupportedCompleteHeader()
    }
}

internal fun unsupportedCompleteHeader(): Nothing =
    rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
