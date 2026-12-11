package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

internal const val TS_MATRIX: String = "rfc3161-request-v1"
internal const val TS_MATRIX_SHA256: String =
    "6b5733c7dd370c9e4f0e1d0e989d976e80c73a19998111c904fc7e1cd34694e5"
internal const val TS_PASS: String = "PASS"
internal const val TS_FAIL: String = "FAIL"
internal const val TS_DIGEST_256: String =
    "0000000000000000000000000000000000000000000000000000000000000000"
internal const val TS_DIGEST_384: String =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
internal const val TS_DIGEST_512: String =
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
internal const val TS_MINIMAL_DER: String =
    "3034020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000"
internal const val TS_CASE_COUNT: Int = 75
internal const val TS_POSITIVE_COUNT: Int = 20
internal const val TS_OVERSIZE_INPUT: Int = 16_385

internal data class TimestampProbeFields(
    val algorithm: TimestampDigestAlgorithm = TimestampDigestAlgorithm.SHA_256,
    val digestHex: String = TS_DIGEST_256,
    val policy: String? = null,
    val nonceHex: String? = null,
    val isCertificateRequested: Boolean = false,
)

internal data class TimestampWireVector(
    val id: String,
    val wireHex: String,
    val fields: TimestampProbeFields,
    val canonicalHex: String = wireHex,
)

internal data class TimestampHostileVector(
    val id: String,
    val wireHex: String,
    val reason: TimestampRequestRejection,
)

internal data class TimestampTypedVector(
    val id: String,
    val fields: TimestampProbeFields,
    val reason: TimestampRequestRejection? = null,
    val canonicalHex: String? = null,
    val limits: TimestampRequestLimits = TimestampRequestLimits(),
)

internal data class TimestampProbeResult(
    val id: String,
    val status: String,
    val observation: String,
)
