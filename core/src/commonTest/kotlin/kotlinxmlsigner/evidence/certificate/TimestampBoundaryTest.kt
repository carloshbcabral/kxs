package kotlinxmlsigner.evidence.certificate

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.TimestampAccuracy
import kotlinxmlsigner.evidence.timestamp.response.TimestampGenerationTime

private val origin = Instant.fromEpochSeconds(0)
private val earliest = Instant.fromEpochSeconds(Long.MIN_VALUE)
private val latest = Instant.fromEpochSeconds(Long.MAX_VALUE)
private const val MILLISECOND = 1_000_000
private const val MICROSECOND = 1_000
private const val HIGH = 999
private const val NANOS = 1_000_000_000
private const val SECOND_FRACTION = "999999999123"
private val exact = TimestampGenerationTime(origin, null)
private val zero = TimestampAccuracy(0, 0, 0)
private val before = TimestampAccuracyWindowRelation.STRICTLY_BEFORE
private val crosses = TimestampAccuracyWindowRelation.SPANS_BOUNDARY
private val after = TimestampAccuracyWindowRelation.AT_OR_AFTER

internal class TimestampBoundaryTest {
    @Test
    fun preservesRemainder() {
        val residual = TimestampGenerationTime(origin, "0000000001")
        val missing = compareTime(exact, null, origin)
        assertEquals(expected = TimestampClaimRelation.AT, actual = missing.generationTimeRelation)
        assertEquals(
            expected = TimestampAccuracyWindowRelation.ACCURACY_UNSPECIFIED,
            actual = missing.accuracyWindowRelation,
        )
        val result = compareTime(residual, zero, origin)
        assertEquals(
            expected = TimestampClaimRelation.AFTER,
            actual = result.generationTimeRelation,
        )
        assertEquals(expected = after, actual = result.accuracyWindowRelation)
        val later = compareTime(residual, zero, Instant.fromEpochSeconds(0, 1))
        assertEquals(
            expected = TimestampClaimRelation.BEFORE,
            actual = later.generationTimeRelation,
        )
        assertEquals(expected = before, actual = later.accuracyWindowRelation)
        val earlier = compareTime(residual, zero, Instant.fromEpochSeconds(0, -1))
        assertEquals(
            expected = TimestampClaimRelation.AFTER,
            actual = earlier.generationTimeRelation,
        )
        assertEquals(expected = after, actual = earlier.accuracyWindowRelation)
    }

    @Test
    fun crossesWholeSeconds() {
        val start =
            TimestampGenerationTime(Instant.fromEpochSeconds(-1, NANOS - 1), SECOND_FRACTION)
        val radius = TimestampAccuracy(1, HIGH, HIGH)
        val nanos = HIGH * MILLISECOND + HIGH * MICROSECOND
        val lower = Instant.fromEpochSeconds(-1, -nanos - 1)
        val upper = Instant.fromEpochSeconds(1, nanos - 1)
        val inside = Instant.fromEpochSeconds(-1, -nanos)
        val beyond = Instant.fromEpochSeconds(1, nanos)
        for ((instant, relation) in
            listOf(
                lower to after,
                inside to crosses,
                origin to crosses,
                upper to crosses,
                beyond to before,
            )) {
            val result = compareTime(start, radius, instant)
            assertEquals(expected = relation, actual = result.accuracyWindowRelation)
        }
    }

    @Test
    fun avoidsEndpointOverflow() {
        val maximum = TimestampAccuracy(Long.MAX_VALUE, HIGH, HIGH)
        val left = TimestampGenerationTime(earliest, null)
        val right = TimestampGenerationTime(latest, "999999999")
        assertEquals(
            expected = crosses,
            actual = compareTime(left, maximum, latest).accuracyWindowRelation,
        )
        assertEquals(
            expected = crosses,
            actual = compareTime(right, maximum, earliest).accuracyWindowRelation,
        )
        assertEquals(
            expected = before,
            actual = compareTime(left, zero, latest).accuracyWindowRelation,
        )
        assertEquals(
            expected = after,
            actual = compareTime(right, zero, earliest).accuracyWindowRelation,
        )
    }
}
