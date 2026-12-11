package kotlinxmlsigner.internal.xml

private const val ESCAPE_WIDTH: Int = 3
private const val FIRST_VISIBLE_NON_ASCII: Int = 0xA0
private const val FREE_SYMBOLS: String = "/@?[]"
private const val URI_SYMBOLS: String = "-_.!~*'();:&=+$,"

/**
 * Checks the spelling admitted by the Android namespace contract. XML characters have already been
 * validated. Never decode escapes or normalize a name used for namespace equality.
 */
internal fun isAbsoluteNamespaceUri(uri: String): Boolean {
    val colon = uri.indexOf(':')
    val start = colon + 1
    if (colon < 1 || start >= uri.length || uri[start] == '#') return false
    return uri.first().isSchemeLetter() &&
        (1 until colon).all { uri[it].isSchemeCharacter() } &&
        uri.hasValidBody(start)
}

private fun Char.isSchemeLetter(): Boolean = this in 'A'..'Z' || this in 'a'..'z'

private fun Char.isSchemeCharacter(): Boolean =
    isSchemeLetter() || this in '0'..'9' || this in "+.-"

private fun String.hasValidBody(start: Int): Boolean {
    val fragment = boundary('#', start)
    if (fragment < length && !validComponent(fragment + 1 until length, FREE_SYMBOLS)) return false
    return if (this[start] == '/') {
        val query = boundary('?', start).coerceAtMost(fragment)
        val path = if (getOrNull(start + 1) == '/') authorityEnd(start + 2) else start
        path >= 0 &&
            validComponent(path until query, "/@") &&
            validComponent(query + 1 until fragment, FREE_SYMBOLS)
    } else {
        validComponent(start until fragment, FREE_SYMBOLS)
    }
}

private fun String.boundary(delimiter: Char, start: Int): Int =
    indexOf(delimiter, start).let { if (it < 0) length else it }

// Registry authorities need no DNS or port checks. Brackets force a server authority.
private fun String.authorityEnd(start: Int): Int {
    val stop = indexOfAny(charArrayOf('/', '?', '#'), start).let { if (it < 0) length else it }
    val bracket = boundary('[', start)
    val isValid =
        when {
            start == length -> {
                false
            }
            bracket >= stop -> {
                validComponent(start until stop, "@")
            }
            else -> {
                val hasValidUserInfo =
                    bracket == start ||
                        (this[bracket - 1] == '@' && validComponent(start until bracket - 1, ""))
                hasValidUserInfo && validNamespaceAddress(bracket + 1 until stop)
            }
        }
    return if (isValid) stop else -1
}

private fun String.validComponent(indices: IntRange, extra: String): Boolean {
    var index = indices.first
    var isValid = true
    while (isValid && index <= indices.last) {
        val character = this[index]
        if (character == '%') {
            isValid =
                indices.last - index >= 2 &&
                    this[index + 1].isUriHexDigit() &&
                    this[index + 2].isUriHexDigit()
            index += ESCAPE_WIDTH
        } else {
            isValid = character.isUriCharacter() || character in extra
            index++
        }
    }
    return isValid
}

private fun Char.isUriCharacter(): Boolean =
    if (code >= FIRST_VISIBLE_NON_ASCII) {
        !isWhitespace()
    } else {
        isSchemeLetter() || this in '0'..'9' || this in URI_SYMBOLS
    }

internal fun Char.isUriHexDigit(): Boolean =
    this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
