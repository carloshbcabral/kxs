package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampFailureInfo
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal enum class TimestampResponseCaseKind {
    AUTHENTICATED,
    REMOTE,
    REJECT,
    OPERATION,
}

internal data class TimestampResponseExpected(
    val status: TimestampResponseStatus,
    val tokenBase64: String? = null,
    val contentBase64: String? = null,
    val serialHex: String? = null,
    val instant: String? = null,
    val fractionalSeconds: String? = null,
    val algorithm: TimestampDigestAlgorithm = TimestampDigestAlgorithm.SHA_256,
    val digestHex: String = TS_DIGEST_256,
    val nonceHex: String? = null,
    val policy: String = "1.2.3.4",
    val messages: List<String> = emptyList(),
    val failures: Set<TimestampFailureInfo> = emptySet(),
    val hasUnassessedExtension: Boolean = false,
)

internal data class TimestampResponseVector(
    val id: String,
    val encodedBase64: String,
    val request: TimestampProbeFields,
    val expected: TimestampResponseExpected,
    val kind: TimestampResponseCaseKind,
    val rejection: TimestampResponseRejection? = null,
    val suppliedCertificateBase64: String? = null,
    val acceptedPolicies: Set<String> = setOf("1.2.3.4"),
    val operation: String? = null,
)
