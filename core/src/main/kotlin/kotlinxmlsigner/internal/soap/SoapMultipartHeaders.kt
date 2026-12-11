package kotlinxmlsigner.internal.soap

private const val SOAP_XML = "application/soap+xml"
private const val SOAP_TEXT = "text/xml"
private const val XOP_XML = "application/xop+xml"
private val boundaryPattern = Regex("""[0-9A-Za-z'()+_,./:=? -]{1,70}""")
private val mimeName = Regex("""[A-Za-z0-9!#$%&'+.^_-]+""")
private val mediaType = Regex("""[A-Za-z0-9!#$%&'+.^_-]+/[A-Za-z0-9!#$%&'+.^_-]+""")
private val parameter =
    Regex("""[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*(?:"([^"\r\n\\]*)"|([^;\s"]+))[ \t]*(?=;|$)""")

internal enum class MimeCharset {
    ASCII,
    UTF8,
}

internal class MultipartMediaType(val media: String, val parameters: Map<String, String>) {
    fun charset(default: MimeCharset = MimeCharset.UTF8): MimeCharset =
        when (parameters["charset"]?.lowercase()) {
            null -> default
            "utf-8" -> MimeCharset.UTF8
            "us-ascii" -> MimeCharset.ASCII
            else -> multipartFailure(SoapMultipartFailure.UNSUPPORTED_CHARSET)
        }

    fun attachmentMedia(): SoapAttachmentMedia =
        when {
            media == XOP_XML || media.startsWith("multipart/") || media.startsWith("message/") -> {
                multipartFailure(SoapMultipartFailure.UNSUPPORTED_MEDIA)
            }
            media == SOAP_TEXT || media == "application/xml" || media.endsWith("+xml") -> {
                charset()
                SoapAttachmentMedia.EXCLUSIVE_XML
            }
            media.startsWith("text/") -> {
                when (charset(MimeCharset.ASCII)) {
                    MimeCharset.ASCII -> SoapAttachmentMedia.ASCII_TEXT
                    MimeCharset.UTF8 -> SoapAttachmentMedia.UTF8_TEXT
                }
            }
            else -> {
                SoapAttachmentMedia.BINARY_OCTETS
            }
        }
}

internal data class SoapMultipartType(
    val boundary: String,
    val rootMedia: String,
    val start: String?,
) {
    companion object {
        fun read(value: String): SoapMultipartType {
            val fields = readMultipartType(value)
            if (fields.media != "multipart/related") {
                multipartFailure(SoapMultipartFailure.UNSUPPORTED_MEDIA)
            }
            val root =
                fields.parameters["type"]?.lowercase()
                    ?: multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
            if (root != SOAP_XML && root != SOAP_TEXT) {
                multipartFailure(SoapMultipartFailure.UNSUPPORTED_MEDIA)
            }
            val boundary =
                fields.parameters["boundary"]
                    ?: multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
            if (!boundaryPattern.matches(boundary) || boundary.endsWith(' ')) {
                multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
            }
            return SoapMultipartType(
                boundary = boundary,
                rootMedia = root,
                start = fields.parameters["start"],
            )
        }
    }
}

internal fun readMultipartType(value: String): MultipartMediaType {
    if (value.any { it != '\t' && it !in ' '..'~' }) {
        multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
    }
    val semicolon = value.indexOf(';').let { if (it < 0) value.length else it }
    val media = value.substring(startIndex = 0, endIndex = semicolon).trim()
    if (!mediaType.matches(media)) multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
    val parameters = HashMap<String, String>()
    var start = semicolon
    while (start < value.length) {
        val match =
            parameter.matchAt(value, start + 1)
                ?: multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
        val key = match.groupValues[1].lowercase()
        val parameterValue =
            (match.groups[2] ?: match.groups[3])?.value
                ?: multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
        if (parameters.put(key, parameterValue) != null) {
            multipartFailure(SoapMultipartFailure.MALFORMED_CONTENT_TYPE)
        }
        start = match.range.last + 1
    }
    return MultipartMediaType(media.lowercase(), parameters)
}

internal data class MultipartHeaders(
    val id: String?,
    val type: MultipartMediaType,
    val encoding: String,
    val next: Int,
    val completeHeaders: SoapSwaCompleteHeaders,
)

internal class MultipartHeaderFields {
    private val fields = HashMap<String, StringBuilder>()
    private var active: StringBuilder? = null

    fun add(line: String) {
        if (line.any { it != '\t' && it !in ' '..'~' }) {
            multipartFailure(SoapMultipartFailure.MALFORMED_HEADERS)
        }
        if (line.first() == ' ' || line.first() == '\t') {
            val existing = active ?: multipartFailure(SoapMultipartFailure.MALFORMED_HEADERS)
            existing.append(line)
            return
        }
        val colon = line.indexOf(':')
        if (colon <= 0) multipartFailure(SoapMultipartFailure.MALFORMED_HEADERS)
        val name = line.substring(startIndex = 0, endIndex = colon).lowercase()
        if (!mimeName.matches(name) || fields.containsKey(name)) {
            multipartFailure(SoapMultipartFailure.MALFORMED_HEADERS)
        }
        val value = StringBuilder(line.substring(colon + 1))
        fields[name] = value
        active = value
    }

    fun finish(next: Int): MultipartHeaders =
        MultipartHeaders(
            id = fields["content-id"]?.run { structuredMimeValue(toString()) },
            type =
                readMultipartType(
                    fields["content-type"]?.run { structuredMimeValue(toString()) } ?: "text/plain",
                ),
            encoding =
                fields["content-transfer-encoding"]?.run { toString().trim().lowercase() }
                    ?: "7bit",
            next = next,
            completeHeaders = SoapSwaCompleteHeaders(fields.mapValues { it.value.toString() }),
        )
}
