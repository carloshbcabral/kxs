package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAccuracy
import kotlinxmlsigner.evidence.timestamp.response.TimestampGenerationTime

/** Position of the closed RFC 3161 accuracy interval relative to a supplied boundary. */
internal enum class TimestampAccuracyWindowRelation {
    /** Every time in the asserted interval precedes the boundary strictly. */
    STRICTLY_BEFORE,

    /** Every time in the asserted interval is at or after the boundary. */
    AT_OR_AFTER,

    /** The asserted interval contains both an earlier time and the boundary. */
    SPANS_BOUNDARY,

    /** The signed token omits the accuracy field. */
    ACCURACY_UNSPECIFIED,
}

/** Factual order of an authenticated time assertion and its stated accuracy interval. */
internal data class TimestampBoundaryComparison(
    /** Exact generation time relative to the caller's boundary, retaining subnanosecond order. */
    val generationTimeRelation: TimestampClaimRelation,
    /** Position of the interval described by the signed token. */
    val accuracyWindowRelation: TimestampAccuracyWindowRelation,
)

/**
 * Compares the request-correlated token's assertions with [boundary]. The caller supplies the
 * boundary and establishes its provenance. This operation does not validate clocks or trust.
 */
internal fun AuthenticatedTimestampResponse.compareTimeTo(
    boundary: Instant,
): TimestampBoundaryComparison = compareTime(generationTime, accuracy, boundary)

/**
 * Compares the embedded token's assertions with [boundary]. The caller supplies the boundary and
 * establishes its provenance. This operation does not validate clocks or trust.
 */
internal fun AuthenticatedEmbeddedTimestamp.compareTimeTo(
    boundary: Instant,
): TimestampBoundaryComparison = compareTime(generationTime, accuracy, boundary)

internal fun compareTime(
    generation: TimestampGenerationTime,
    accuracy: TimestampAccuracy?,
    boundary: Instant,
): TimestampBoundaryComparison =
    TimestampBoundaryComparison(
        TimestampPathRequirements.claimRelation(generation, boundary),
        accuracy?.windowRelation(generation.instant, boundary)
            ?: TimestampAccuracyWindowRelation.ACCURACY_UNSPECIFIED,
    )

private const val NANOS_PER_MILLI = 1_000_000
private const val NANOS_PER_MICRO = 1_000
private const val NANOS_PER_SECOND = 1_000_000_000

private fun TimestampAccuracy.windowRelation(
    projection: Instant,
    boundary: Instant,
): TimestampAccuracyWindowRelation {
    // The radius is integral in nanoseconds. Both endpoints keep the same residue
    // below a nanosecond, so it cannot change either comparison with an Instant.
    return if (projection < boundary) {
        if (compareRadiusToGap(earlier = projection, later = boundary) < 0) {
            TimestampAccuracyWindowRelation.STRICTLY_BEFORE
        } else {
            TimestampAccuracyWindowRelation.SPANS_BOUNDARY
        }
    } else if (compareRadiusToGap(earlier = boundary, later = projection) <= 0) {
        TimestampAccuracyWindowRelation.AT_OR_AFTER
    } else {
        TimestampAccuracyWindowRelation.SPANS_BOUNDARY
    }
}

// Compare exact fields without constructing endpoints or rounding a large Duration.
// Since later >= earlier, unsigned subtraction also spans the signed epoch boundary.
private fun TimestampAccuracy.compareRadiusToGap(earlier: Instant, later: Instant): Int {
    val nanos = milliseconds * NANOS_PER_MILLI + microseconds * NANOS_PER_MICRO
    var gapSeconds = later.epochSeconds.toULong() - earlier.epochSeconds.toULong()
    var gapNanos = later.nanosecondsOfSecond - earlier.nanosecondsOfSecond
    if (gapNanos < 0) {
        gapSeconds--
        gapNanos += NANOS_PER_SECOND
    }
    val order = seconds.toULong().compareTo(gapSeconds)
    return if (order == 0) nanos.compareTo(gapNanos) else order
}
