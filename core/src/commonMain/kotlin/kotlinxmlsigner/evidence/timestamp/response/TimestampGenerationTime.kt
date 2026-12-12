package kotlinxmlsigner.evidence.timestamp.response

import kotlin.time.Instant

/**
 * Authenticated TSA time assertion. This is not an accepted trusted clock value.
 *
 * [instant] is the native nanosecond-resolution projection. [fractionalSeconds] retains every
 * native-decoded fractional digit, including precision beyond nanoseconds. Consumers must not use
 * the projection to silently accept a sub-nanosecond validity boundary.
 */
internal class TimestampGenerationTime(
    /** Native time projection, truncated beyond nanoseconds. */
    val instant: Instant,
    /** Exact fractional digits, or null when no fractional component was encoded. */
    val fractionalSeconds: String?,
)

/** Authenticated accuracy assertion, not a measurement or certification of the TSA clock. */
internal class TimestampAccuracy(
    /** Nonnegative seconds within this increment's native Long profile. */
    val seconds: Long,
    /** Milliseconds, zero when absent and otherwise 1..999. */
    val milliseconds: Int,
    /** Microseconds, zero when absent and otherwise1..999. */
    val microseconds: Int,
)
