package kotlinxmlsigner.verification

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAssessment
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseResult
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

private const val ALGORITHM_ACCURACY_MICROS: Int = 999

internal suspend fun algorithmAuthenticate(
    vector: TimestampAlgorithmVector,
): TimestampResponseResult =
    TimestampResponseAuthenticator()
        .authenticate(
            encodedResponse = responseBytes(vector.responseBase64),
            expectedRequest =
                timestampModel(
                    TimestampProbeFields(
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                ),
            acceptedPolicies = setOf(RESPONSE_POLICY),
        )

internal fun algorithmAssert(
    actual: TimestampResponseResult,
    vector: TimestampAlgorithmVector,
): Unit {
    check(actual is AuthenticatedTimestampResponse) {
        "Expected an authenticated untrusted algorithm response."
    }
    check(actual.status == TimestampResponseStatus.GRANTED) { "Algorithm response status changed." }
    check(actual.responseDer.contentEquals(responseBytes(vector.responseBase64))) {
        "Algorithm response bytes changed."
    }
    check(actual.tokenDer.contentEquals(responseBytes(checkNotNull(vector.tokenBase64)))) {
        "Algorithm token bytes changed."
    }
    check(actual.tstInfoDer.contentEquals(responseBytes(checkNotNull(vector.contentBase64)))) {
        "Algorithm TSTInfo bytes changed."
    }
    check(
        actual.signerCertificateDer.contentEquals(
            responseBytes(checkNotNull(vector.certificateBase64)),
        ),
    ) {
        "Algorithm signer identity changed."
    }
    check(
        actual.algorithm == TimestampDigestAlgorithm.SHA_256 &&
            actual.digest.contentEquals(TS_DIGEST_256.hexToByteArray()),
    ) {
        "Document imprint and CMS digest were confused."
    }
    algorithmInfo(actual)
}

private fun algorithmInfo(actual: AuthenticatedTimestampResponse): Unit {
    check(actual.policy == RESPONSE_POLICY && actual.nonce.contentEquals("80".hexToByteArray())) {
        "Algorithm request binding fields changed."
    }
    check(
        !actual.isSerialNumberNegative &&
            actual.serialNumberMagnitude.contentEquals("06".hexToByteArray()),
    ) {
        "Algorithm token serial changed."
    }
    check(
        actual.generationTime.instant == Instant.parse(TimestampResponseFixtureData.INSTANT_F005) &&
            actual.generationTime.fractionalSeconds == TimestampResponseFixtureData.FRACTION_F005,
    ) {
        "Algorithm token generation time changed."
    }
    val accuracy = checkNotNull(actual.accuracy)
    check(
        accuracy.seconds == 1L &&
            accuracy.milliseconds == 1 &&
            accuracy.microseconds == ALGORITHM_ACCURACY_MICROS,
    ) {
        "Algorithm token accuracy changed."
    }
    check(actual.isOrderingAsserted && actual.unassessedExtensions.isEmpty()) {
        "Algorithm token optional fields changed."
    }
    check(
        actual.pathAssessment == TimestampAssessment.NOT_ASSESSED &&
            actual.revocationAssessment == TimestampAssessment.NOT_ASSESSED &&
            actual.timeAssessment == TimestampAssessment.NOT_ASSESSED,
    ) {
        "Algorithm authentication was promoted to trusted evidence."
    }
}
