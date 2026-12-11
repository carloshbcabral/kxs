package kotlinxmlsigner.verification

import java.util.Base64
import kotlin.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAssessment
import kotlinxmlsigner.evidence.timestamp.response.TimestampRemoteResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseResult

private const val RESPONSE_ACCURACY_MICROS: Int = 999
private const val RESPONSE_EXTENSION_LAST: Byte = 3

internal fun responseBytes(encoded: String): ByteArray = Base64.getDecoder().decode(encoded)

internal suspend fun responseAuthenticate(
    vector: TimestampResponseVector,
    limits: TimestampResponseLimits = TimestampResponseLimits(),
): TimestampResponseResult =
    TimestampResponseAuthenticator(limits = limits)
        .authenticate(
            encodedResponse = responseBytes(vector.encodedBase64),
            expectedRequest = timestampModel(vector.request),
            signerCertificates =
                vector.suppliedCertificateBase64?.let { listOf(responseBytes(it)) }.orEmpty(),
            acceptedPolicies = vector.acceptedPolicies,
        )

internal fun responseIsSafe(failure: TimestampResponseException): Boolean =
    failure.message == "Timestamp response rejected: ${failure.reason.name}." &&
        failure.cause == null &&
        failure.suppressed.isEmpty()

internal fun responseAssertAuth(
    actual: TimestampResponseResult,
    vector: TimestampResponseVector,
): Unit {
    check(actual is AuthenticatedTimestampResponse) { "Expected authenticated untrusted response." }
    val expected = vector.expected
    check(actual.status == expected.status) { "Authenticated status mismatch." }
    check(actual.responseDer.contentEquals(responseBytes(vector.encodedBase64))) {
        "Original response bytes changed."
    }
    check(actual.tokenDer.contentEquals(responseBytes(checkNotNull(expected.tokenBase64)))) {
        "Original token bytes changed."
    }
    check(actual.tstInfoDer.contentEquals(responseBytes(checkNotNull(expected.contentBase64)))) {
        "TSTInfo bytes changed."
    }
    check(actual.signerCertificateDer.contentEquals(TimestampResponseCertificates.signer())) {
        "ESS-bound signer bytes changed."
    }
    check(
        actual.algorithm == expected.algorithm &&
            actual.digest.contentEquals(expected.digestHex.hexToByteArray()),
    ) {
        "Authenticated imprint mismatch."
    }
    check(
        actual.policy == expected.policy &&
            actual.nonce.contentEquals(expected.nonceHex?.hexToByteArray()),
    ) {
        "Authenticated policy or nonce mismatch."
    }
    check(
        !actual.isSerialNumberNegative &&
            actual.serialNumberMagnitude.contentEquals(
                checkNotNull(expected.serialHex).hexToByteArray(),
            ),
    ) {
        "Authenticated serial was truncated or changed."
    }
    check(
        actual.generationTime.instant == Instant.parse(checkNotNull(expected.instant)) &&
            actual.generationTime.fractionalSeconds == expected.fractionalSeconds,
    ) {
        "Exact asserted time changed."
    }
    responseAssertAssessments(actual, expected)
}

private fun responseAssertAssessments(
    actual: AuthenticatedTimestampResponse,
    expected: TimestampResponseExpected,
): Unit {
    val accuracy = checkNotNull(actual.accuracy)
    check(
        accuracy.seconds == 1L &&
            accuracy.milliseconds == 1 &&
            accuracy.microseconds == RESPONSE_ACCURACY_MICROS,
    ) {
        "Authenticated accuracy changed."
    }
    check(actual.isOrderingAsserted) { "Authenticated ordering assertion changed." }
    check(
        actual.pathAssessment == TimestampAssessment.NOT_ASSESSED &&
            actual.revocationAssessment == TimestampAssessment.NOT_ASSESSED &&
            actual.timeAssessment == TimestampAssessment.NOT_ASSESSED,
    ) {
        "Authentication was promoted to trusted evidence."
    }
    check(actual.unassessedExtensions.size == if (expected.hasUnassessedExtension) 1 else 0) {
        "Noncritical extension evidence was lost or invented."
    }
    if (expected.hasUnassessedExtension) {
        val extension = actual.unassessedExtensions.single()
        check(
            extension.oid == "1.2.3.99" &&
                extension.value.contentEquals(byteArrayOf(1, 2, RESPONSE_EXTENSION_LAST)) &&
                extension.assessment == TimestampAssessment.NOT_ASSESSED,
        ) {
            "Noncritical extension was interpreted or changed."
        }
        extension.value.fill(0)
        check(extension.value.contentEquals(byteArrayOf(1, 2, RESPONSE_EXTENSION_LAST))) {
            "Extension value ownership failed."
        }
    }
}

internal fun responseAssertRemote(
    actual: TimestampResponseResult,
    vector: TimestampResponseVector,
): Unit {
    check(actual is TimestampRemoteResponse) { "Remote status was promoted to authentication." }
    check(
        actual.status == vector.expected.status &&
            actual.statusMessages == vector.expected.messages &&
            actual.failureInfo == vector.expected.failures,
    ) {
        "Remote status or bounded fields changed."
    }
    check(actual.responseDer.contentEquals(responseBytes(vector.encodedBase64))) {
        "Remote response bytes changed."
    }
}

internal suspend fun responseObserve(
    id: String,
    operation: suspend () -> Unit,
): TimestampProbeResult =
    try {
        operation()
        TimestampProbeResult(id = id, status = TS_PASS, observation = "MATCH")
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: TimestampResponseException) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = failure.reason.name)
    } catch (_: Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNEXPECTED_EXCEPTION")
    }

internal suspend fun responseExpectFailure(
    id: String,
    reason: TimestampResponseRejection,
    operation: suspend () -> Unit,
): TimestampProbeResult =
    try {
        operation()
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "ACCEPTED")
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: TimestampResponseException) {
        val isExpected = failure.reason == reason && responseIsSafe(failure)
        TimestampProbeResult(
            id = id,
            status = if (isExpected) TS_PASS else TS_FAIL,
            observation = failure.reason.name,
        )
    } catch (_: Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNEXPECTED_EXCEPTION")
    }
