package kotlinxmlsigner.internal.fiscal

import kotlin.time.Instant

private const val EMISSION_LENGTH = 25
private val emissionPattern =
    Regex(
        """20([0-9]{2})-([0-9]{2})-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[+-](?:0[0-9]|1[01])|\+12):00""",
    )

/** Validate dhEmi but keep the issuer's local year and month for the fiscal access key. */
internal fun fiscalEmissionYearMonth(value: String): String? {
    if (value.length != EMISSION_LENGTH) return null
    val match = emissionPattern.matchEntire(value)
    return if (match == null || Instant.parseOrNull(value) == null) {
        null
    } else {
        val (year, month) = match.destructured
        year + month
    }
}
