package kotlinxmlsigner.internal.as4

import kotlin.time.Instant
import kotlinxmlsigner.internal.time.parseXmlInstant

private val utcTime =
    Regex(
        "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](?:\\.[0-9]{1,9})?(?<zone>Z|[+-]00:00)?",
    )

/** ebMS MessageInfo timestamps are always UTC, including when the Z designator is absent. */
internal fun parseAs4Timestamp(value: String): Instant? {
    val match = utcTime.matchEntire(value) ?: return null
    val utc = if (match.groups["zone"] == null) "${value}Z" else value
    // XML Schema 1.0 excludes year zero.
    return if (value.startsWith("0000-")) null else parseXmlInstant(utc)
}
