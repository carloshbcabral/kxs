package kotlinxmlsigner.internal.soap

/** Reasons why a decoded MIME part cannot be bound to exactly one signature reference. */
internal enum class SoapAttachmentMembershipFailure {
    COUNT_LIMIT,
    ID_LENGTH_LIMIT,
    INVALID_CONTENT_ID,
    INVALID_CID_REFERENCE,
    DUPLICATE_CONTENT_ID,
    DUPLICATE_CID_REFERENCE,
    UNMATCHED_CONTENT_ID,
}

internal class SoapAttachmentMembershipException(val reason: SoapAttachmentMembershipFailure) :
    IllegalArgumentException("SOAP attachment membership rejected: ${reason.name}.")

/**
 * Matches signature references to the current message's MIME part indexes. Header values are
 * already parsed and must contain one modern message identifier in brackets. The MIME root is
 * excluded. The result does not authenticate the parts; each matched part still needs its own
 * digest check.
 */
internal class SoapAttachmentMembership(
    private val maxParts: Int,
    private val maxIdentifierBytes: Int,
) {
    init {
        require(maxParts >= 0 && maxIdentifierBytes >= 0) {
            "Membership limits must be non-negative."
        }
    }

    fun match(contentIds: List<String>, referenceUris: List<String>): IntArray {
        if (contentIds.size > maxParts || referenceUris.size > maxParts) {
            membershipFailure(SoapAttachmentMembershipFailure.COUNT_LIMIT)
        }
        val indexes = HashMap<String, Int>()
        for ((index, value) in contentIds.withIndex()) {
            checkLength(value)
            val id = readContentId(value)
            if (indexes.put(id, index) != null) {
                membershipFailure(SoapAttachmentMembershipFailure.DUPLICATE_CONTENT_ID)
            }
        }
        val referenced = HashSet<String>()
        val matches = IntArray(referenceUris.size)
        for ((position, uri) in referenceUris.withIndex()) {
            checkLength(uri)
            val id = readCidReference(uri)
            if (!referenced.add(id)) {
                membershipFailure(SoapAttachmentMembershipFailure.DUPLICATE_CID_REFERENCE)
            }
            matches[position] =
                indexes[id]
                    ?: membershipFailure(SoapAttachmentMembershipFailure.UNMATCHED_CONTENT_ID)
        }
        if (matches.size != indexes.size) {
            membershipFailure(SoapAttachmentMembershipFailure.UNMATCHED_CONTENT_ID)
        }
        return matches
    }

    private fun checkLength(value: String) {
        // Accepted identifiers and URI spellings are ASCII, so character and byte counts agree.
        if (value.length > maxIdentifierBytes) {
            membershipFailure(SoapAttachmentMembershipFailure.ID_LENGTH_LIMIT)
        }
    }
}

private fun readContentId(value: String): String {
    val id = value.removeSurrounding(prefix = "<", suffix = ">")
    if (id.length == value.length || !isMessageId(id)) {
        membershipFailure(SoapAttachmentMembershipFailure.INVALID_CONTENT_ID)
    }
    return id
}

private const val CID_SCHEME = "cid:"
private const val HEX_RADIX = 16
private const val DECIMAL_RADIX = 10
private const val ESCAPE_WIDTH = 3
private const val ASCII_MAX = 127

private fun readCidReference(uri: String): String {
    if (!uri.startsWith(CID_SCHEME, ignoreCase = true)) {
        membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
    }
    val id = decodeCid(uri)
    if (!isMessageId(id)) membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
    return id
}

private fun decodeCid(uri: String): String = buildString {
    var index = CID_SCHEME.length
    while (index < uri.length) {
        val current = uri[index]
        if (current == '%') {
            append(decodeEscape(uri, index))
            index += ESCAPE_WIDTH
        } else {
            if (!(current.isAsciiAlphanumeric() || current in "-._~!$&'()*+,;=@")) {
                membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
            }
            append(current)
            index++
        }
    }
}

private fun decodeEscape(uri: String, index: Int): Char {
    if (uri.length - index < ESCAPE_WIDTH) {
        membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
    }
    val high = uri[index + 1].asciiHexDigit()
    val low = uri[index + 2].asciiHexDigit()
    val decoded = high * HEX_RADIX + low
    if (decoded > ASCII_MAX) {
        membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
    }
    return decoded.toChar()
}

private fun Char.asciiHexDigit(): Int =
    when (this) {
        in '0'..'9' -> this - '0'
        in 'a'..'f' -> this - 'a' + DECIMAL_RADIX
        in 'A'..'F' -> this - 'A' + DECIMAL_RADIX
        else -> membershipFailure(SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE)
    }

private fun isMessageId(value: String): Boolean {
    val at = value.indexOf('@')
    if (at <= 0 || at == value.lastIndex) return false
    val left = value.substring(startIndex = 0, endIndex = at)
    val right = value.substring(at + 1)
    return isDotAtom(left) && (isDotAtom(right) || isDomainLiteral(right))
}

private fun isDotAtom(value: String): Boolean =
    value.isNotEmpty() &&
        !value.startsWith('.') &&
        !value.endsWith('.') &&
        !value.contains("..") &&
        value.all { it.isAsciiAlphanumeric() || it in ".!#$%&'*+-/=?^_`{|}~" }

private fun isDomainLiteral(value: String): Boolean =
    value.startsWith('[') &&
        value.endsWith(']') &&
        value.substring(startIndex = 1, endIndex = value.lastIndex).all {
            it in '!'..'Z' || it in '^'..'~'
        }

private fun Char.isAsciiAlphanumeric(): Boolean =
    this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'

private fun membershipFailure(reason: SoapAttachmentMembershipFailure): Nothing =
    throw SoapAttachmentMembershipException(reason)
