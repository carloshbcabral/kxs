package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampAlgorithmVectors3 {
    val values: List<TimestampAlgorithmVector> =
        listOf(
            TimestampAlgorithmVector(
                id = "A019",
                responseBase64 = TimestampAlgorithmFixtureData.value("A019.response"),
                rejection = TimestampResponseRejection.DISALLOWED_KEY,
            ),
            TimestampAlgorithmVector(
                id = "A020",
                responseBase64 = TimestampAlgorithmFixtureData.value("A020.response"),
                rejection = TimestampResponseRejection.DISALLOWED_KEY,
            ),
            TimestampAlgorithmVector(
                id = "A021",
                responseBase64 = TimestampAlgorithmFixtureData.value("A021.response"),
                rejection = TimestampResponseRejection.UNSUPPORTED_VERSION,
            ),
            TimestampAlgorithmVector(
                id = "A022",
                responseBase64 = TimestampAlgorithmFixtureData.value("A022.response"),
                rejection = TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE,
            ),
            TimestampAlgorithmVector(
                id = "A023",
                responseBase64 = TimestampAlgorithmFixtureData.value("A023.response"),
                rejection = TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE,
            ),
            TimestampAlgorithmVector(
                id = "A024",
                responseBase64 = TimestampAlgorithmFixtureData.value("A024.response"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampAlgorithmVector(
                id = "A025",
                responseBase64 = TimestampAlgorithmFixtureData.value("A025.response"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
            TimestampAlgorithmVector(
                id = "A026",
                responseBase64 = TimestampAlgorithmFixtureData.value("A026.response"),
                rejection = TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
            ),
            TimestampAlgorithmVector(
                id = "A027",
                responseBase64 = TimestampAlgorithmFixtureData.value("A027.response"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampAlgorithmVector(
                id = "A028",
                responseBase64 = TimestampAlgorithmFixtureData.value("A028.response"),
                tokenBase64 = TimestampAlgorithmFixtureData.value("A028.token"),
                contentBase64 = TimestampAlgorithmFixtureData.value("A028.content"),
                certificateBase64 = TimestampAlgorithmFixtureData.value("A028.certificate"),
            ),
            TimestampAlgorithmVector(
                id = "A029",
                responseBase64 = TimestampAlgorithmFixtureData.value("A029.response"),
                rejection = TimestampResponseRejection.ALGORITHM_MISMATCH,
            ),
        )
}
