package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors11 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H101",
                response = TimestampSchemaFixtureData.value("H101.response"),
                certificate = TimestampSchemaFixtureData.value("H101.certificate"),
                token = TimestampSchemaFixtureData.value("H101.token"),
                content = TimestampSchemaFixtureData.value("H101.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H102",
                response = TimestampSchemaFixtureData.value("H102.response"),
                certificate = TimestampSchemaFixtureData.value("H102.certificate"),
                token = TimestampSchemaFixtureData.value("H102.token"),
                content = TimestampSchemaFixtureData.value("H102.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H103",
                response = TimestampSchemaFixtureData.value("H103.response"),
                certificate = TimestampSchemaFixtureData.value("H103.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
            ),
            TimestampSchemaVector(
                id = "H104",
                response = TimestampSchemaFixtureData.value("H104.response"),
                certificate = TimestampSchemaFixtureData.value("H104.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
            ),
            TimestampSchemaVector(
                id = "H105",
                response = TimestampSchemaFixtureData.value("H105.response"),
                certificate = TimestampSchemaFixtureData.value("H105.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
            ),
            TimestampSchemaVector(
                id = "H106",
                response = TimestampSchemaFixtureData.value("H106.response"),
                certificate = TimestampSchemaFixtureData.value("H106.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampSchemaVector(
                id = "H107",
                response = TimestampSchemaFixtureData.value("H107.response"),
                certificate = TimestampSchemaFixtureData.value("H107.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H108",
                response = TimestampSchemaFixtureData.value("H108.response"),
                certificate = TimestampSchemaFixtureData.value("H108.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H109",
                response = TimestampSchemaFixtureData.value("H109.response"),
                certificate = TimestampSchemaFixtureData.value("H109.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H110",
                response = TimestampSchemaFixtureData.value("H110.response"),
                certificate = TimestampSchemaFixtureData.value("H110.certificate"),
                token = TimestampSchemaFixtureData.value("H110.token"),
                content = TimestampSchemaFixtureData.value("H110.content"),
                expected = TimestampSchemaExpected(),
            ),
        )
}
