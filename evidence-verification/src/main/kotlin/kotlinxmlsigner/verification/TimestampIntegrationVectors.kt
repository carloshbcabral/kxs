package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

internal data class TimestampLimitVector(
    val id: String,
    val field: String,
    val create: () -> TimestampRequestLimits,
)

internal data class TimestampIntegrationReject(
    val id: String,
    val reason: TimestampRequestRejection,
    val wireHex: String = TS_MINIMAL_DER,
    val fields: TimestampProbeFields = TimestampProbeFields(),
    val limits: TimestampRequestLimits = TimestampRequestLimits(),
    val isEncoding: Boolean = false,
)

/** Public API input cases predeclared separately from the unchanged75+6 corpora. */
internal object TimestampIntegrationVectors {
    fun limits(): List<TimestampLimitVector> = firstLimits() + secondLimits()

    fun rejections(): List<TimestampIntegrationReject> =
        firstRejects() + secondRejects() + lastRejects()

    private fun firstLimits(): List<TimestampLimitVector> =
        listOf(
            TimestampLimitVector(
                id = "I001",
                field = "maxInputBytes",
                create = { TimestampRequestLimits(maxInputBytes = -1) },
            ),
            TimestampLimitVector(
                id = "I002",
                field = "maxInputBytes",
                create = { TimestampRequestLimits(maxInputBytes = 16_385) },
            ),
            TimestampLimitVector(
                id = "I003",
                field = "maxOutputBytes",
                create = { TimestampRequestLimits(maxOutputBytes = -1) },
            ),
            TimestampLimitVector(
                id = "I004",
                field = "maxOutputBytes",
                create = { TimestampRequestLimits(maxOutputBytes = 16_385) },
            ),
            TimestampLimitVector(
                id = "I005",
                field = "maxDepth",
                create = { TimestampRequestLimits(maxDepth = -1) },
            ),
        )

    private fun secondLimits(): List<TimestampLimitVector> =
        listOf(
            TimestampLimitVector(
                id = "I006",
                field = "maxDepth",
                create = { TimestampRequestLimits(maxDepth = 9) },
            ),
            TimestampLimitVector(
                id = "I007",
                field = "maxNonceBytes",
                create = { TimestampRequestLimits(maxNonceBytes = -1) },
            ),
            TimestampLimitVector(
                id = "I008",
                field = "maxNonceBytes",
                create = { TimestampRequestLimits(maxNonceBytes = 33) },
            ),
            TimestampLimitVector(
                id = "I009",
                field = "maxPolicyCharacters",
                create = { TimestampRequestLimits(maxPolicyCharacters = -1) },
            ),
            TimestampLimitVector(
                id = "I010",
                field = "maxPolicyCharacters",
                create = { TimestampRequestLimits(maxPolicyCharacters = 129) },
            ),
        )

    private fun firstRejects(): List<TimestampIntegrationReject> =
        listOf(
            TimestampIntegrationReject(
                id = "I013",
                reason = TimestampRequestRejection.INVALID_REQUEST,
                wireHex =
                    "3034040101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
            ),
            TimestampIntegrationReject(
                id = "I014",
                reason = TimestampRequestRejection.INVALID_REQUEST,
                wireHex =
                    "3043020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000020101020101020101020101020101",
            ),
            TimestampIntegrationReject(
                id = "I015",
                reason = TimestampRequestRejection.INVALID_DER,
                wireHex =
                    "3036020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000600",
            ),
            TimestampIntegrationReject(
                id = "I016",
                reason = TimestampRequestRejection.POLICY_LIMIT,
                wireHex =
                    "3039020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000006032a0304",
                limits = TimestampRequestLimits(maxPolicyCharacters = 2),
            ),
            TimestampIntegrationReject(
                id = "I017",
                reason = TimestampRequestRejection.POLICY_LIMIT,
                wireHex =
                    "3039020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000006032a0304",
                limits = TimestampRequestLimits(maxPolicyCharacters = 6),
            ),
        )

    private fun secondRejects(): List<TimestampIntegrationReject> =
        listOf(
            TimestampIntegrationReject(
                id = "I018",
                reason = TimestampRequestRejection.POLICY_LIMIT,
                fields =
                    TimestampProbeFields(
                        policy = "1.2.3.4",
                    ),
                limits = TimestampRequestLimits(maxPolicyCharacters = 6),
                isEncoding = true,
            ),
            TimestampIntegrationReject(
                id = "I019",
                reason = TimestampRequestRejection.NONCE_LIMIT,
                wireHex =
                    "3038020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000002020080",
                limits = TimestampRequestLimits(maxNonceBytes = 0),
            ),
            TimestampIntegrationReject(
                id = "I020",
                reason = TimestampRequestRejection.NONCE_LIMIT,
                wireHex =
                    "3037020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000020100",
                limits = TimestampRequestLimits(maxNonceBytes = 0),
            ),
            TimestampIntegrationReject(
                id = "I021",
                reason = TimestampRequestRejection.NONCE_LIMIT,
                fields =
                    TimestampProbeFields(
                        nonceHex = "7f",
                    ),
                limits = TimestampRequestLimits(maxNonceBytes = 0),
                isEncoding = true,
            ),
            TimestampIntegrationReject(
                id = "I022",
                reason = TimestampRequestRejection.NONCE_LIMIT,
                wireHex =
                    "3057020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000221010101010101010101010101010101010101010101010101010101010101010101",
            ),
        )

    private fun lastRejects(): List<TimestampIntegrationReject> =
        listOf(
            TimestampIntegrationReject(
                id = "I023",
                reason = TimestampRequestRejection.NONCE_LIMIT,
                wireHex =
                    "3058020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000022201010101010101010101010101010101010101010101010101010101010101010101",
            ),
            TimestampIntegrationReject(
                id = "I026",
                reason = TimestampRequestRejection.INVALID_REQUEST,
                wireHex =
                    "3044020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000a00b300906032a030404020500020101",
            ),
            TimestampIntegrationReject(
                id = "I027",
                reason = TimestampRequestRejection.INVALID_DER,
                wireHex =
                    "30330200302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
            ),
        )
}
