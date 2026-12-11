package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

/** Hostile wire bytes are exact fixtures, never mutated from product output. */
internal object TimestampRequestHostileVectors {
    fun all(): List<TimestampHostileVector> =
        group1() + group2() + group3() + group4() + group5() + group6() + group7() + group8()

    private fun group1(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R021",
                wireHex = "",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R022",
                wireHex =
                    "3034020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R023",
                wireHex =
                    "3034020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R024",
                wireHex =
                    "3034020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000003034020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R025",
                wireHex =
                    "3134020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
        )

    private fun group2(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R026",
                wireHex =
                    "3080020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R027",
                wireHex =
                    "308134020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R028",
                wireHex =
                    "30820034020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R029",
                wireHex =
                    "3034020102302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.UNSUPPORTED_VERSION,
            ),
            TimestampHostileVector(
                id = "R030",
                wireHex =
                    "303502020001302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
        )

    private fun group3(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R031",
                wireHex =
                    "3031302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R032",
                wireHex = "3003020101",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R033",
                wireHex =
                    "3034020101312f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R034",
                wireHex = "3012020101300d300b0609608648016503040201",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R035",
                wireHex =
                    "30360201013031300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000500",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
        )

    private fun group4(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R036",
                wireHex =
                    "30290201013024300004200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R037",
                wireHex =
                    "30370201013032300e06096086480165030402010101ff04200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_ALGORITHM_PARAMETERS,
            ),
            TimestampHostileVector(
                id = "R038",
                wireHex =
                    "30370201013032300e060960864801650304020105010004200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R039",
                wireHex =
                    "30380201013033300f06096086480165030402010500050004200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R040",
                wireHex =
                    "302e0201013029300506032a030404200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.UNSUPPORTED_ALGORITHM,
            ),
        )

    private fun group5(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R041",
                wireHex =
                    "3033020101302e300b0609608648016503040201041f00000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.DIGEST_LENGTH,
            ),
            TimestampHostileVector(
                id = "R042",
                wireHex =
                    "30350201013030300b06096086480165030402010421000000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.DIGEST_LENGTH,
            ),
            TimestampHostileVector(
                id = "R043",
                wireHex =
                    "3037020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000201ff",
                reason = TimestampRequestRejection.INVALID_NONCE,
            ),
            TimestampHostileVector(
                id = "R044",
                wireHex =
                    "3036020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000200",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R045",
                wireHex =
                    "3038020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000202007f",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
        )

    private fun group6(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R046",
                wireHex =
                    "3037020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000010100",
                reason = TimestampRequestRejection.DER_DEFAULT_PRESENT,
            ),
            TimestampHostileVector(
                id = "R047",
                wireHex =
                    "3037020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000010101",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R048",
                wireHex =
                    "303a020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000020101020102",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R049",
                wireHex =
                    "303c020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000002010106032a0304",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R050",
                wireHex =
                    "3036020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000a100",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
        )

    private fun group7(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R051",
                wireHex =
                    "3041020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000a00b300906032a030404020500",
                reason = TimestampRequestRejection.UNSUPPORTED_EXTENSIONS,
            ),
            TimestampHostileVector(
                id = "R052",
                wireHex =
                    "3036020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000a000",
                reason = TimestampRequestRejection.UNSUPPORTED_EXTENSIONS,
            ),
            TimestampHostileVector(
                id = "R053",
                wireHex =
                    "3043020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000a00d300b300906032a030404020500",
                reason = TimestampRequestRejection.UNSUPPORTED_EXTENSIONS,
            ),
            TimestampHostileVector(
                id = "R054",
                wireHex =
                    "303a020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000101ff0101ff",
                reason = TimestampRequestRejection.INVALID_REQUEST,
            ),
            TimestampHostileVector(
                id = "R055",
                wireHex =
                    "3038020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000602802a",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
        )

    private fun group8(): List<TimestampHostileVector> =
        listOf(
            TimestampHostileVector(
                id = "R056",
                wireHex =
                    "30360201013031300b0609608648016503040201242204200000000000000000000000000000000000000000000000000000000000000000",
                reason = TimestampRequestRejection.INVALID_DER,
            ),
            TimestampHostileVector(
                id = "R057",
                wireHex = "00".repeat(TS_OVERSIZE_INPUT),
                reason = TimestampRequestRejection.INPUT_LIMIT,
            ),
            TimestampHostileVector(
                id = "R058",
                wireHex = "30123010300e300c300a30083006300430023000",
                reason = TimestampRequestRejection.DEPTH_LIMIT,
            ),
        )
}
