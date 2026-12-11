package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampAlgorithmVectors2 {
    val values: List<TimestampAlgorithmVector> =
        listOf(
            TimestampAlgorithmVector(
                id = "A010",
                responseBase64 = TimestampAlgorithmFixtureData.value("A010.response"),
                tokenBase64 = TimestampAlgorithmFixtureData.value("A010.token"),
                contentBase64 = TimestampAlgorithmFixtureData.value("A010.content"),
                certificateBase64 = TimestampAlgorithmFixtureData.value("A010.certificate"),
            ),
            TimestampAlgorithmVector(
                id = "A011",
                responseBase64 = TimestampAlgorithmFixtureData.value("A011.response"),
                tokenBase64 = TimestampAlgorithmFixtureData.value("A011.token"),
                contentBase64 = TimestampAlgorithmFixtureData.value("A011.content"),
                certificateBase64 = TimestampAlgorithmFixtureData.value("A011.certificate"),
            ),
            TimestampAlgorithmVector(
                id = "A012",
                responseBase64 = TimestampAlgorithmFixtureData.value("A012.response"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
            TimestampAlgorithmVector(
                id = "A013",
                responseBase64 = TimestampAlgorithmFixtureData.value("A013.response"),
                rejection = TimestampResponseRejection.ALGORITHM_MISMATCH,
            ),
            TimestampAlgorithmVector(
                id = "A014",
                responseBase64 = TimestampAlgorithmFixtureData.value("A014.response"),
                rejection = TimestampResponseRejection.INVALID_SIGNATURE,
            ),
            TimestampAlgorithmVector(
                id = "A015",
                responseBase64 = TimestampAlgorithmFixtureData.value("A015.response"),
                rejection = TimestampResponseRejection.INVALID_SIGNATURE,
            ),
            TimestampAlgorithmVector(
                id = "A016",
                responseBase64 = TimestampAlgorithmFixtureData.value("A016.response"),
                rejection = TimestampResponseRejection.INVALID_SIGNATURE,
            ),
            TimestampAlgorithmVector(
                id = "A017",
                responseBase64 = TimestampAlgorithmFixtureData.value("A017.response"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampAlgorithmVector(
                id = "A018",
                responseBase64 = TimestampAlgorithmFixtureData.value("A018.response"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
        )
}
