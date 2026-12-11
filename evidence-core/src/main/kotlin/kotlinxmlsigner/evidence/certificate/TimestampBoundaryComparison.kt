package kotlinxmlsigner.evidence.certificate

import java.time.Duration
import kotlin.time.Instant
import kotlin.time.toJavaInstant
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAccuracy
import kotlinxmlsigner.evidence.timestamp.response.TimestampGenerationTime

/** Position of the closed RFC 3161 accuracy interval relative to a supplied boundary. */
public enum class TimestampAccuracyWindowRelation {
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
// Keep construction and the public ABI limited to observations emitted by the authenticated APIs.
@Suppress("detekt.UseDataClass")
public class TimestampBoundaryComparison
internal constructor(
    /** Exact generation time relative to the caller's boundary, retaining subnanosecond order. */
    public val generationTimeRelation: TimestampClaimRelation,
    /** Position of the interval described by the signed token. */
    public val accuracyWindowRelation: TimestampAccuracyWindowRelation,
)

/**
 * Compares the request-correlated token's assertions with [boundary]. The caller supplies the
 * boundary and establishes its provenance. This operation does not validate clocks or trust.
 */
public fun AuthenticatedTimestampResponse.compareTimeTo(
    boundary: Instant,
): TimestampBoundaryComparison = compareTime(generationTime, accuracy, boundary)

/**
 * Compares the embedded token's assertions with [boundary]. The caller supplies the boundary and
 * establishes its provenance. This operation does not validate clocks or trust.
 */
public fun AuthenticatedEmbeddedTimestamp.compareTimeTo(
    boundary: Instant,
): TimestampBoundaryComparison = compareTime(generationTime, accuracy, boundary)

private fun compareTime(
    generation: TimestampGenerationTime,
    accuracy: TimestampAccuracy?,
    boundary: Instant,
): TimestampBoundaryComparison =
    TimestampBoundaryComparison(
        TimestampPathRequirements.claimRelation(generation, boundary),
        accuracy?.windowRelation(generation.instant, boundary)
            ?: TimestampAccuracyWindowRelation.ACCURACY_UNSPECIFIED,
    )

private const val NANOS_PER_MILLI: Long = 1_000_000
private const val NANOS_PER_MICRO: Long = 1_000

private fun TimestampAccuracy.windowRelation(
    projection: Instant,
    boundary: Instant,
): TimestampAccuracyWindowRelation {
    val radius =
        Duration.ofSeconds(seconds, milliseconds * NANOS_PER_MILLI + microseconds * NANOS_PER_MICRO)
    val distance = Duration.between(projection.toJavaInstant(), boundary.toJavaInstant())
    // Each endpoint has the same residual fraction as genTime. An endpoint on a nanosecond
    // boundary, plus a residual in [0, 1 ns), is always on or beyond it. Comparing offsets
    // also avoids constructing endpoints outside the representable Instant range.
    return when {
        radius < distance -> TimestampAccuracyWindowRelation.STRICTLY_BEFORE
        radius.negated() >= distance -> TimestampAccuracyWindowRelation.AT_OR_AFTER
        else -> TimestampAccuracyWindowRelation.SPANS_BOUNDARY
    }
}
