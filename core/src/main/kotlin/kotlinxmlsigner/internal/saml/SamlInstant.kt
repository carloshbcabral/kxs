package kotlinxmlsigner.internal.saml

import kotlin.time.Instant

private const val MAXIMUM_INSTANT_CHARACTERS = 64
private const val TIME_WIDTH = 8

/**
 * Parse at most nanosecond precision on the Kotlin time scale. Never round a leap second. XML
 * Schema also allows midnight at the end of the named date, with a zero fraction.
 */
internal fun parseSamlInstant(value: String): Instant? {
    if (value.length > MAXIMUM_INSTANT_CHARACTERS || hasNegativeZeroYear(value)) return null
    return Instant.parseOrNull(value) ?: endOfDay(value)
}

// Keep the sign significant. Kotlin time otherwise accepts -0000 as the year 0000.
private fun hasNegativeZeroYear(value: String): Boolean =
    value.startsWith('-') && value.drop(1).substringBefore('-').all { it == '0' }

private fun endOfDay(value: String): Instant? {
    val start = value.indexOf('T', ignoreCase = true) + 1
    if (start == 0 || !value.startsWith("24:00:00", start)) return null
    // Midnight at the start of the first supported day can be out of range east of UTC.
    val lastSecond =
        value.replaceRange(
            startIndex = start,
            endIndex = start + TIME_WIDTH,
            replacement = "23:59:59",
        )
    return Instant.parseOrNull(lastSecond)
        ?.takeIf { it.nanosecondsOfSecond == 0 }
        ?.let(::followingSecond)
}

private fun followingSecond(parsed: Instant): Instant? {
    // fromEpochSeconds saturates outside the supported range. Never return a clamped deadline.
    val next = parsed.epochSeconds + 1
    return Instant.fromEpochSeconds(next).takeIf { it.epochSeconds == next }
}
