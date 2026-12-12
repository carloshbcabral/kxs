package kotlinxmlsigner.internal.time

import kotlin.time.Instant

private const val FIRST_SECOND = -62_135_596_800L
private const val LAST_SECOND = 253_402_300_799L
private const val NANOS_PER_SECOND = 1_000_000_000

/** Render a signer claim in UTC with full precision and a year from 0001 through 9999. */
internal fun xadesSigningTime(epochSeconds: Long, nanosecondsOfSecond: Int): String? {
    // Check both fields before Instant can normalize the adjustment or clamp the seconds.
    if (
        epochSeconds !in FIRST_SECOND..LAST_SECOND || nanosecondsOfSecond !in 0..<NANOS_PER_SECOND
    ) {
        return null
    }
    return Instant.fromEpochSeconds(epochSeconds, nanosecondsOfSecond).toString()
}
