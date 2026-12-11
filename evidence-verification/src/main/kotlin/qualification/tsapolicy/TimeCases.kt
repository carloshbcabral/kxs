package qualification.tsapolicy

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.TimestampClaimRelation
import kotlinxmlsigner.evidence.certificate.TimestampPathRequirements
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TstTimeSchema
import qualification.evidence.EvidenceObservations

private const val GENERALIZED_SECONDS = "20260102030405"
private const val FRACTION_LIMIT = 128
private const val LOW_ACCURACY = 1
private const val HIGH_ACCURACY = 999

internal fun EvidenceObservations.verifyTimestampTime() {
    observed("P15-whole-seconds") {
        check(TstTimeSchema.read(time("${GENERALIZED_SECONDS}Z")).fractionalSeconds == null)
    }
    observed("P16-fraction-at-limit") {
        val fraction = "1".repeat(FRACTION_LIMIT)
        check(
            TstTimeSchema.read(time("$GENERALIZED_SECONDS.${fraction}Z")).fractionalSeconds ==
                fraction,
        )
    }
    observed("P17-fraction-over-limit") {
        val fraction = "1".repeat(FRACTION_LIMIT + 1)
        rejects(TimestampResponseRejection.TIME_LIMIT) {
            TstTimeSchema.read(time("$GENERALIZED_SECONDS.${fraction}Z"))
        }
    }
    observed("P18-fraction-trailing-zero") {
        rejects(TimestampResponseRejection.INVALID_TIME) {
            TstTimeSchema.read(time("$GENERALIZED_SECONDS.010Z"))
        }
    }
    observed("P19-negative-accuracy-seconds") {
        rejects(TimestampResponseRejection.INVALID_ACCURACY) {
            TstTimeSchema.accuracy(element("30030201ff"))
        }
    }
    observed("P20-accuracy-upper-and-lower-bounds") {
        val value = TstTimeSchema.accuracy(element("3007020100800203e7"))
        val micro = TstTimeSchema.accuracy(element("3003810101"))
        check(
            value.seconds == 0L &&
                value.milliseconds == HIGH_ACCURACY &&
                micro.microseconds == LOW_ACCURACY,
        )
    }
    observed("P21-zero-milliseconds") {
        rejects(TimestampResponseRejection.INVALID_ACCURACY) {
            TstTimeSchema.accuracy(element("3003800100"))
        }
    }
    observed("P22-unconsumed-accuracy-field") {
        rejects(TimestampResponseRejection.INVALID_ACCURACY) {
            TstTimeSchema.accuracy(element("30020500"))
        }
    }
    observed("P23-accuracy-seconds-outside-long") {
        rejects(TimestampResponseRejection.INVALID_ACCURACY) {
            TstTimeSchema.accuracy(element("300b0209008000000000000000"))
        }
    }
    observed("P24-accuracy-milliseconds-outside-int") {
        rejects(TimestampResponseRejection.INVALID_ACCURACY) {
            TstTimeSchema.accuracy(element("300780050080000000"))
        }
    }
}

internal fun EvidenceObservations.verifyTimestampPrecision() {
    val whole = Instant.parse("2026-01-02T03:04:05Z")
    val exactNanosecond = Instant.parse("2026-01-02T03:04:05.123456789Z")
    expectPrecision(
        id = "T01-whole-second-equals-assessment",
        generalized = "${GENERALIZED_SECONDS}Z",
        assessment = whole,
        expected = TimestampClaimRelation.AT,
    )
    expectPrecision(
        id = "T02-nine-decimal-digits-equal-assessment",
        generalized = "$GENERALIZED_SECONDS.123456789Z",
        assessment = exactNanosecond,
        expected = TimestampClaimRelation.AT,
    )
    expectPrecision(
        id = "T03-extra-fraction-after-projected-instant",
        generalized = "$GENERALIZED_SECONDS.123456789001Z",
        assessment = exactNanosecond,
        expected = TimestampClaimRelation.AFTER,
    )
    expectPrecision(
        id = "T04-small-fraction-after-whole-second",
        generalized = "$GENERALIZED_SECONDS.00000000001Z",
        assessment = whole,
        expected = TimestampClaimRelation.AFTER,
    )
    expectPrecision(
        id = "T05-extra-fraction-before-higher-nanosecond",
        generalized = "$GENERALIZED_SECONDS.123456789001Z",
        assessment = exactNanosecond + 1.nanoseconds,
        expected = TimestampClaimRelation.BEFORE,
    )
    expectPrecision(
        id = "T06-exact-nanosecond-after-lower-assessment",
        generalized = "$GENERALIZED_SECONDS.123456789Z",
        assessment = exactNanosecond - 1.nanoseconds,
        expected = TimestampClaimRelation.AFTER,
    )
}

private fun EvidenceObservations.expectPrecision(
    id: String,
    generalized: String,
    assessment: Instant,
    expected: TimestampClaimRelation,
) {
    observed(id) {
        val claim = TstTimeSchema.read(time(generalized))
        val actual = TimestampPathRequirements.claimRelation(claim, assessment)
        check(actual == expected) { "$id expected $expected, observed $actual" }
    }
}

private fun time(value: String): Asn1Element =
    Asn1Primitive(Asn1Element.Tag.TIME_GENERALIZED, value.encodeToByteArray())
