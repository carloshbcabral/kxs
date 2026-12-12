package kotlinxmlsigner.internal.time

import kotlin.time.Instant

private const val TIME_WIDTH = 8

/**
 * Convert a bounded timestamp after the caller checks its protocol's year and zone rules. XML
 * Schema permits midnight at the end of the given date with a zero fraction.
 */
internal fun parseXmlInstant(value: String): Instant? =
    Instant.parseOrNull(value) ?: endOfDay(value)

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
