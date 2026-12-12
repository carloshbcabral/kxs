package kotlinxmlsigner.internal.xml

private const val ADDRESS_GROUPS: Int = 8
private const val HEX_GROUP_WIDTH: Int = 4
private const val DECIMAL_OCTETS: Int = 4
private const val MAX_OCTET: Int = 255
private const val BASE_TEN: Int = 10

/** Checks the portion after '[' through the end of a bracketed namespace authority. */
internal fun String.validNamespaceAddress(authority: IntRange): Boolean {
    val close = indexOf(']', authority.first)
    if (close !in authority) return false
    val scope = indexOf('%', authority.first)
    val hasScope = scope in authority.first until close
    val end = if (hasScope) scope else close
    return validIpv6(authority.first until end) &&
        (!hasScope || validScope(scope + 1 until close)) &&
        (close == authority.last || validPort(close + 1..authority.last))
}

private fun String.validScope(scope: IntRange): Boolean =
    !scope.isEmpty() && scope.all { this[it].isUriScopeCharacter() }

private fun Char.isUriScopeCharacter(): Boolean =
    this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9' || this in "_."

internal fun String.validPort(port: IntRange): Boolean =
    this[port.first] == ':' && decimal(port.first + 1..port.last, Int.MAX_VALUE)

private fun String.decimal(indices: IntRange, maximum: Int): Boolean {
    var value = 0
    for (index in indices) {
        val digit = this[index] - '0'
        if (digit !in 0 until BASE_TEN || value > (maximum - digit) / BASE_TEN) return false
        value = value * BASE_TEN + digit
    }
    return true
}

// A single double colon replaces at least one group. Only the final two groups can be dotted.
private fun String.validIpv6(address: IntRange): Boolean {
    val gap = indexOf("::", address.first)
    if (gap !in address) return groupCount(address, allowDotted = true) == ADDRESS_GROUPS
    val left = groupCount(address.first until gap, allowDotted = false)
    val right = groupCount(gap + 2..address.last, allowDotted = true)
    return left >= 0 && right >= 0 && left + right < ADDRESS_GROUPS
}

private fun String.groupCount(part: IntRange, allowDotted: Boolean): Int {
    var count = 0
    var start = part.first
    for (index in part) {
        if (this[index] == ':') {
            if (!hexGroup(start until index)) return -1
            count++
            start = index + 1
        }
    }
    val last = start..part.last
    return when {
        part.isEmpty() -> 0
        hexGroup(last) -> count + 1
        allowDotted && dottedAddress(last) -> count + 2
        else -> -1
    }
}

private fun String.hexGroup(group: IntRange): Boolean =
    !group.isEmpty() &&
        group.last - group.first < HEX_GROUP_WIDTH &&
        group.all { this[it].isUriHexDigit() }

internal fun String.dottedAddress(indices: IntRange): Boolean {
    var start = indices.first
    var count = 1
    for (index in indices) {
        if (this[index] == '.') {
            if (index == start || !decimal(start until index, MAX_OCTET)) return false
            count++
            start = index + 1
        }
    }
    return count == DECIMAL_OCTETS &&
        start <= indices.last &&
        decimal(start..indices.last, MAX_OCTET)
}
