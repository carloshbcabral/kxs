package kotlinxmlsigner.internal.soap

import java.nio.charset.CharacterCodingException
import java.util.Base64

private const val BASE64_BLOCK = 4
private const val BASE64_BYTES_PER_BLOCK = 3
private const val ASCII_MAX = 127
private const val HEX_MASK = 15
private const val HEX_SHIFT = 4
private const val HEX = "0123456789abcdef"

internal enum class SoapMultipartFailure {
    INPUT_LIMIT,
    HEADER_LIMIT,
    PART_LIMIT,
    MALFORMED_CONTENT_TYPE,
    MALFORMED_FRAMING,
    MALFORMED_HEADERS,
    MISSING_ROOT,
    ROOT_MEDIA_MISMATCH,
    MISSING_CONTENT_ID,
    DUPLICATE_CONTENT_ID,
    INVALID_CONTENT_ID,
    UNSUPPORTED_MEDIA,
    UNSUPPORTED_CHARSET,
    UNSUPPORTED_TRANSFER_ENCODING,
    INVALID_TRANSFER_ENCODING,
    MISSING_ATTACHMENT,
    MEDIA_POLICY_MISMATCH,
}

internal class SoapMultipartException(val reason: SoapMultipartFailure) :
    IllegalArgumentException("SOAP multipart rejected: " + reason.name)

internal data class SoapMultipartLimits(
    val maxWireBytes: Int,
    val maxParts: Int,
    val maxHeaderBytes: Int,
    val maxDecodedBytes: Int,
) {
    init {
        require(maxWireBytes >= 0 && maxParts >= 0 && maxHeaderBytes >= 0 && maxDecodedBytes >= 0)
    }
}

internal class SoapMultipartPackage(
    val envelope: String,
    private val parts: List<SoapSwaPart>,
) {
    fun attachmentsFor(expected: Map<String, SoapAttachmentMedia>): List<SoapSwaPart> {
        val identifiers = parts.mapTo(HashSet()) { it.contentId }
        if (!identifiers.containsAll(expected.keys)) {
            multipartFailure(SoapMultipartFailure.MISSING_ATTACHMENT)
        }
        if (expected.size != parts.size || parts.any { expected[it.contentId] != it.media }) {
            multipartFailure(SoapMultipartFailure.MEDIA_POLICY_MISMATCH)
        }
        return parts.map { it.copy(bytes = it.bytes.copyOf()) }
    }
}

internal class SoapMultipartReader(private val limits: SoapMultipartLimits) {
    fun read(contentType: String, received: ByteArray): SoapMultipartPackage {
        if (received.size > limits.maxWireBytes) multipartFailure(SoapMultipartFailure.INPUT_LIMIT)
        if (contentType.length > limits.maxHeaderBytes) {
            multipartFailure(SoapMultipartFailure.HEADER_LIMIT)
        }
        val outer = SoapMultipartType.read(contentType)
        val body =
            MultipartBody(
                data = received.copyOf(),
                prefix = ("--" + outer.boundary).encodeToByteArray(),
            )
        val raw = readParts(body)
        validateIds(raw)
        val selected =
            if (outer.start == null) {
                raw.indices.firstOrNull()
            } else {
                raw.indexOfFirst { it.headers.id == outer.start }.takeIf { it >= 0 }
            }
        val rootIndex = selected ?: multipartFailure(SoapMultipartFailure.MISSING_ROOT)
        val root = raw[rootIndex]
        if (root.headers.type.media != outer.rootMedia) {
            multipartFailure(SoapMultipartFailure.ROOT_MEDIA_MISMATCH)
        }
        val charset = root.headers.type.charset()
        val rootText = decodeEnvelope(root.bytes, charset)
        val attachments = raw.mapIndexedNotNull { index, part ->
            if (index == rootIndex) null else part.toAttachment()
        }
        return SoapMultipartPackage(rootText, attachments)
    }

    private fun readParts(body: MultipartBody): List<DecodedMimePart> {
        val parts = ArrayList<DecodedMimePart>()
        var marker = body.nextBoundary(0)
        var remaining = limits.maxDecodedBytes
        while (!marker.isClosed) {
            if (parts.size == limits.maxParts) multipartFailure(SoapMultipartFailure.PART_LIMIT)
            val headers = body.headers(start = marker.next, limit = limits.maxHeaderBytes)
            marker = body.nextBoundary(headers.next)
            val input = body.partBytes(start = headers.next, boundary = marker.start)
            val decoded = decodePart(input = input, encoding = headers.encoding, limit = remaining)
            remaining -= decoded.size
            parts.add(DecodedMimePart(headers, decoded))
        }
        return parts
    }

    private fun validateIds(parts: List<DecodedMimePart>) {
        val values = parts.mapNotNull { it.headers.id }
        val references = values.map(::multipartCid)
        val longest = (values + references).maxOfOrNull(String::length) ?: 0
        try {
            SoapAttachmentMembership(maxParts = limits.maxParts, maxIdentifierBytes = longest)
                .match(contentIds = values, referenceUris = references)
        } catch (failure: SoapAttachmentMembershipException) {
            multipartFailure(
                if (failure.reason == SoapAttachmentMembershipFailure.DUPLICATE_CONTENT_ID) {
                    SoapMultipartFailure.DUPLICATE_CONTENT_ID
                } else {
                    SoapMultipartFailure.INVALID_CONTENT_ID
                },
            )
        }
    }
}

private class DecodedMimePart(val headers: MultipartHeaders, val bytes: ByteArray) {
    fun toAttachment(): SoapSwaPart =
        SoapSwaPart(
            contentId = headers.id ?: multipartFailure(SoapMultipartFailure.MISSING_CONTENT_ID),
            media = headers.type.attachmentMedia(),
            bytes = bytes,
            completeHeaders = headers.completeHeaders,
        )
}

private fun decodeEnvelope(bytes: ByteArray, charset: MimeCharset): String {
    if (charset == MimeCharset.ASCII && bytes.any { !it.isMimeAscii() }) {
        multipartFailure(SoapMultipartFailure.UNSUPPORTED_CHARSET)
    }
    return try {
        bytes.decodeToString(throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        multipartFailure(SoapMultipartFailure.UNSUPPORTED_CHARSET)
    }
}

private fun decodePart(input: ByteArray, encoding: String, limit: Int): ByteArray {
    if (encoding == "base64") return decodeMultipartBase64(input = input, limit = limit)
    val isInvalid =
        when (encoding) {
            "binary" -> false
            "8bit" -> input.any { it.toInt() == 0 }
            "7bit" -> input.any { !it.isMimeAscii() }
            else -> multipartFailure(SoapMultipartFailure.UNSUPPORTED_TRANSFER_ENCODING)
        }
    if (isInvalid) multipartFailure(SoapMultipartFailure.INVALID_TRANSFER_ENCODING)
    if (input.size > limit) multipartFailure(SoapMultipartFailure.INPUT_LIMIT)
    return input
}

private fun decodeMultipartBase64(input: ByteArray, limit: Int): ByteArray {
    val compact = ByteArray(input.size)
    var size = 0
    for (value in input) {
        val symbol = value.toInt().toChar()
        if (symbol !in "\r\n \t") compact[size++] = value
    }
    if (size % BASE64_BLOCK != 0) multipartFailure(SoapMultipartFailure.INVALID_TRANSFER_ENCODING)
    val pad = (size - 2 until size).count { it >= 0 && compact[it].toInt().toChar() == '=' }
    if (size / BASE64_BLOCK * BASE64_BYTES_PER_BLOCK - pad > limit) {
        multipartFailure(SoapMultipartFailure.INPUT_LIMIT)
    }
    return try {
        Base64.getDecoder().decode(compact.copyOf(size))
    } catch (_: IllegalArgumentException) {
        multipartFailure(SoapMultipartFailure.INVALID_TRANSFER_ENCODING)
    }
}

private fun Byte.isMimeAscii(): Boolean = toInt() in 1..ASCII_MAX

private fun multipartCid(contentId: String): String = buildString {
    append("cid:")
    for (symbol in contentId.removeSurrounding(prefix = "<", suffix = ">")) {
        append('%')
        append(HEX[(symbol.code ushr HEX_SHIFT) and HEX_MASK])
        append(HEX[symbol.code and HEX_MASK])
    }
}

internal fun multipartFailure(reason: SoapMultipartFailure): Nothing =
    throw SoapMultipartException(reason)
