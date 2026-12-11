package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

/** Typed input fixtures preserve their predeclared validation categories. */
internal object TimestampRequestTypedVectors {
    fun all(): List<TimestampTypedVector> = invalidDigests() + invalidFields() + outputCases()

    private fun invalidDigests(): List<TimestampTypedVector> =
        listOf(
            TimestampTypedVector(
                id = "R059",
                fields =
                    TimestampProbeFields(
                        digestHex =
                            "00000000000000000000000000000000000000000000000000000000000000",
                    ),
                reason = TimestampRequestRejection.DIGEST_LENGTH,
            ),
            TimestampTypedVector(
                id = "R060",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_384,
                        digestHex =
                            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    ),
                reason = TimestampRequestRejection.DIGEST_LENGTH,
            ),
            TimestampTypedVector(
                id = "R061",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_512,
                        digestHex =
                            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    ),
                reason = TimestampRequestRejection.DIGEST_LENGTH,
            ),
        )

    private fun invalidFields(): List<TimestampTypedVector> =
        listOf(
            TimestampTypedVector(
                id = "R062",
                fields =
                    TimestampProbeFields(
                        nonceHex = "",
                    ),
                reason = TimestampRequestRejection.INVALID_NONCE,
            ),
            TimestampTypedVector(
                id = "R063",
                fields =
                    TimestampProbeFields(
                        nonceHex =
                            "010101010101010101010101010101010101010101010101010101010101010101",
                    ),
                reason = TimestampRequestRejection.NONCE_LIMIT,
            ),
            TimestampTypedVector(
                id = "R064",
                fields =
                    TimestampProbeFields(
                        policy = "1..2",
                    ),
                reason = TimestampRequestRejection.INVALID_POLICY,
            ),
            TimestampTypedVector(
                id = "R065",
                fields =
                    TimestampProbeFields(
                        policy =
                            "2.9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
                    ),
                reason = TimestampRequestRejection.POLICY_LIMIT,
            ),
        )

    private fun outputCases(): List<TimestampTypedVector> =
        listOf(
            TimestampTypedVector(
                id = "R066",
                fields = TimestampProbeFields(),
                reason = TimestampRequestRejection.OUTPUT_LIMIT,
                limits = TimestampRequestLimits(maxOutputBytes = 0),
            ),
            TimestampTypedVector(
                id = "R067",
                fields =
                    TimestampProbeFields(
                        nonceHex = "0080",
                    ),
                canonicalHex =
                    "3038020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000002020080",
            ),
        )
}
