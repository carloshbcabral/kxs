package kotlinxmlsigner.internal.time

import kotlin.time.Instant

private val dateTime =
    Regex(
        """[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))""",
    )

/** Parse a bounded, trimmed CRL or OCSP time claim with an explicit XML offset. */
internal fun parseClassicReferenceTime(value: String): Instant? {
    if (value.startsWith("0000-") || !dateTime.matches(value)) return null
    // Classic reference capture rejects end-of-day notation, even with a zero fraction.
    return Instant.parseOrNull(value)
}
