package kotlinxmlsigner.verification

import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec
import kotlinxmlsigner.evidence.timestamp.TimestampRequestException
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

internal fun timestampModel(fields: TimestampProbeFields): TimestampRequest =
    TimestampRequest(
        algorithm = fields.algorithm,
        digest = fields.digestHex.hexToByteArray(),
        requestedPolicy = fields.policy,
        nonce = fields.nonceHex?.hexToByteArray(),
        requestCertificate = fields.isCertificateRequested,
    )

internal fun timestampAssertFields(
    actual: TimestampRequest,
    expected: TimestampProbeFields,
): Unit {
    check(actual.algorithm == expected.algorithm) { "Timestamp algorithm mismatch." }
    check(actual.digest.contentEquals(expected.digestHex.hexToByteArray())) {
        "Timestamp digest bytes mismatch."
    }
    check(actual.requestedPolicy == expected.policy) { "Timestamp policy mismatch." }
    check(actual.nonce.contentEquals(expected.nonceHex?.hexToByteArray())) {
        "Timestamp nonce magnitude mismatch."
    }
    check(actual.requestCertificate == expected.isCertificateRequested) {
        "Timestamp certificate request mismatch."
    }
}

internal fun timestampIsSafe(failure: TimestampRequestException): Boolean =
    failure.message == "Timestamp request rejected: " + failure.reason.name + "." &&
        failure.cause == null &&
        failure.suppressed.isEmpty()

internal suspend fun timestampObserve(
    id: String,
    operation: suspend () -> Unit,
): TimestampProbeResult =
    try {
        operation()
        TimestampProbeResult(id = id, status = TS_PASS, observation = "MATCH")
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: TimestampRequestException) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = failure.reason.name)
    } catch (_: Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNEXPECTED_EXCEPTION")
    }

internal suspend fun timestampExpectFailure(
    id: String,
    reason: TimestampRequestRejection,
    operation: suspend () -> Unit,
): TimestampProbeResult =
    try {
        operation()
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "ACCEPTED")
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: TimestampRequestException) {
        val isExpected = failure.reason == reason && timestampIsSafe(failure)
        TimestampProbeResult(
            id = id,
            status = if (isExpected) TS_PASS else TS_FAIL,
            observation = failure.reason.name,
        )
    } catch (_: Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNEXPECTED_EXCEPTION")
    }

internal suspend fun timestampPositive(vector: TimestampWireVector): TimestampProbeResult =
    timestampObserve(vector.id) {
        val codec = TimestampRequestCodec()
        val expectedWire = vector.canonicalHex.hexToByteArray()
        val encoded = codec.encode(timestampModel(vector.fields))
        check(encoded.contentEquals(expectedWire)) { "Timestamp encoded bytes mismatch." }
        val decoded = codec.decode(vector.wireHex.hexToByteArray())
        timestampAssertFields(decoded, vector.fields)
        check(codec.encode(decoded).contentEquals(expectedWire)) {
            "Timestamp normalized re-encoding mismatch."
        }
    }

internal suspend fun timestampTyped(vector: TimestampTypedVector): TimestampProbeResult {
    val expectedReason = vector.reason
    return if (expectedReason != null) {
        timestampExpectFailure(vector.id, expectedReason) {
            TimestampRequestCodec(limits = vector.limits).encode(timestampModel(vector.fields))
        }
    } else {
        timestampObserve(vector.id) {
            val expectedWire = checkNotNull(vector.canonicalHex).hexToByteArray()
            val codec = TimestampRequestCodec(limits = vector.limits)
            val encoded = codec.encode(timestampModel(vector.fields))
            check(encoded.contentEquals(expectedWire)) { "Timestamp normalized nonce mismatch." }
            timestampAssertFields(codec.decode(encoded), vector.fields.copy(nonceHex = "80"))
        }
    }
}
