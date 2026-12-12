package kotlinxmlsigner.internal.time

import kotlin.time.Instant

// The existing OPC format uses a four-digit UTC year, from 0000 through 9999.
private const val FIRST_SECOND = -62_167_219_200L
private const val LAST_SECOND = 253_402_300_799L

/** Render the start of the claimed second without rounding or consulting a clock. */
internal fun opcClaimedTime(epochSeconds: Long): String {
    // Check before conversion because fromEpochSeconds can clamp out-of-range inputs.
    require(epochSeconds in FIRST_SECOND..LAST_SECOND)
    return Instant.fromEpochSeconds(epochSeconds).toString()
}
