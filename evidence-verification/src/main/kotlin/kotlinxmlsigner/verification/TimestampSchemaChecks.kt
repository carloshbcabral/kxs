package kotlinxmlsigner.verification

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAssessment
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseResult
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

private const val SCHEMA_CHECK_DIGEST_BYTES: Int = 32
private const val SCHEMA_CHECK_SERIAL: Byte = 6

internal fun schemaAssertAuthenticated(
    actual: TimestampResponseResult,
    vector: TimestampSchemaVector,
): Unit {
    check(actual is AuthenticatedTimestampResponse) { "Expected an authenticated untrusted token." }
    check(actual.status == TimestampResponseStatus.GRANTED)
    check(actual.responseDer.contentEquals(schemaBytes(vector.response)))
    check(actual.tokenDer.contentEquals(schemaBytes(checkNotNull(vector.token))))
    check(actual.tstInfoDer.contentEquals(schemaBytes(checkNotNull(vector.content))))
    check(actual.signerCertificateDer.contentEquals(schemaBytes(vector.certificate)))
    check(
        actual.algorithm == TimestampDigestAlgorithm.SHA_256 &&
            actual.digest.contentEquals(ByteArray(SCHEMA_CHECK_DIGEST_BYTES)),
    )
    check(actual.policy == "1.2.3.4")
    check(
        actual.nonce.contentEquals(
            if (vector.expected.isNoncePresent) byteArrayOf(Byte.MIN_VALUE) else null,
        ),
    )
    check(
        !actual.isSerialNumberNegative &&
            actual.serialNumberMagnitude.contentEquals(byteArrayOf(SCHEMA_CHECK_SERIAL)),
    )
    check(actual.generationTime.instant == Instant.parse(vector.expected.time.instant))
    check(actual.generationTime.fractionalSeconds == vector.expected.time.fraction)
    schemaAssertAssessments(actual, vector.expected)
}

private fun schemaAssertAssessments(
    actual: AuthenticatedTimestampResponse,
    expected: TimestampSchemaExpected,
): Unit {
    val accuracy = expected.accuracy
    if (accuracy == null) {
        check(actual.accuracy == null)
    } else {
        val observed = checkNotNull(actual.accuracy)
        check(
            observed.seconds == accuracy.seconds &&
                observed.milliseconds == accuracy.milliseconds &&
                observed.microseconds == accuracy.microseconds,
        )
    }
    check(actual.isOrderingAsserted == expected.isOrdered)
    check(actual.unassessedExtensions.isEmpty())
    check(actual.pathAssessment == TimestampAssessment.NOT_ASSESSED)
    check(actual.revocationAssessment == TimestampAssessment.NOT_ASSESSED)
    check(actual.timeAssessment == TimestampAssessment.NOT_ASSESSED)
}
