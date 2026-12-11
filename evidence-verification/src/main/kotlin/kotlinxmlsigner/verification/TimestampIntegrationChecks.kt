package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec
import kotlinxmlsigner.evidence.timestamp.TimestampRequestException
import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

internal object TimestampIntegrationChecks {
    fun badLimit(vector: TimestampLimitVector): Unit {
        try {
            vector.create()
        } catch (_: TimestampRequestException) {
            error("Configuration failure became input rejection.")
        } catch (failure: IllegalArgumentException) {
            check(failure.message == vector.field + " exceeds the request profile.") {
                "Configuration error exposed unexpected diagnostics."
            }
            check(failure.cause == null && failure.suppressed.isEmpty()) {
                "Configuration error retained nested diagnostics."
            }
            return
        }
        error("Invalid request configuration was accepted.")
    }

    fun zeroLimits(): Unit {
        val limits =
            TimestampRequestLimits(
                maxInputBytes = 0,
                maxOutputBytes = 0,
                maxDepth = 0,
                maxNonceBytes = 0,
                maxPolicyCharacters = 0,
            )
        val values =
            listOf(
                limits.maxInputBytes,
                limits.maxOutputBytes,
                limits.maxDepth,
                limits.maxNonceBytes,
                limits.maxPolicyCharacters,
            )
        check(values.all { it == 0 }) { "Zero request configuration was altered." }
    }

    suspend fun ceilingDefaults(): Unit {
        val limits =
            TimestampRequestLimits(
                maxInputBytes = 16_384,
                maxOutputBytes = 16_384,
                maxDepth = 8,
                maxNonceBytes = 32,
                maxPolicyCharacters = 128,
            )
        val values =
            listOf(
                limits.maxInputBytes,
                limits.maxOutputBytes,
                limits.maxDepth,
                limits.maxNonceBytes,
                limits.maxPolicyCharacters,
            )
        val expected = listOf(16_384, 16_384, 8, 32, 128)
        check(values == expected) { "Ceiling request configuration was altered." }
        val request =
            TimestampRequest(
                algorithm = TimestampDigestAlgorithm.SHA_256,
                digest = TS_DIGEST_256.hexToByteArray(),
            )
        timestampAssertFields(request, TimestampProbeFields())
        val codec = TimestampRequestCodec(limits = limits)
        val wire = TS_MINIMAL_DER.hexToByteArray()
        check(codec.encode(request).contentEquals(wire)) { "Default model encoding mismatch." }
        timestampAssertFields(codec.decode(wire), TimestampProbeFields())
    }

    suspend fun shallowDepth(): Unit {
        val codec = TimestampRequestCodec(limits = TimestampRequestLimits(maxDepth = 3))
        val encode =
            timestampExpectFailure("I024", TimestampRequestRejection.DEPTH_LIMIT) {
                codec.encode(timestampModel(TimestampProbeFields()))
            }
        val decode =
            timestampExpectFailure("I024", TimestampRequestRejection.DEPTH_LIMIT) {
                codec.decode(TS_MINIMAL_DER.hexToByteArray())
            }
        check(encode.status == TS_PASS && decode.status == TS_PASS) {
            "The reduced depth budget did not reject both operations."
        }
    }

    suspend fun opaqueDepth(): Unit {
        val vector = TimestampRequestPositiveVectors.all().first { it.id == "R015" }
        val codec = TimestampRequestCodec(limits = TimestampRequestLimits(maxDepth = 4))
        val wire = vector.wireHex.hexToByteArray()
        check(codec.encode(timestampModel(vector.fields)).contentEquals(wire)) {
            "Opaque digest encoding changed bytes or depth."
        }
        timestampAssertFields(codec.decode(wire), vector.fields)
    }
}
