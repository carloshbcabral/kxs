package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors1 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H001",
                response = TimestampSchemaFixtureData.value("H001.response"),
                certificate = TimestampSchemaFixtureData.value("H001.certificate"),
                rejection = TimestampResponseRejection.STATUS_TOKEN_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H002",
                response = TimestampSchemaFixtureData.value("H002.response"),
                certificate = TimestampSchemaFixtureData.value("H002.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H003",
                response = TimestampSchemaFixtureData.value("H003.response"),
                certificate = TimestampSchemaFixtureData.value("H003.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H004",
                response = TimestampSchemaFixtureData.value("H004.response"),
                certificate = TimestampSchemaFixtureData.value("H004.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H005",
                response = TimestampSchemaFixtureData.value("H005.response"),
                certificate = TimestampSchemaFixtureData.value("H005.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H006",
                response = TimestampSchemaFixtureData.value("H006.response"),
                certificate = TimestampSchemaFixtureData.value("H006.certificate"),
                rejection = TimestampResponseRejection.UNKNOWN_STATUS,
            ),
            TimestampSchemaVector(
                id = "H007",
                response = TimestampSchemaFixtureData.value("H007.response"),
                certificate = TimestampSchemaFixtureData.value("H007.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H008",
                response = TimestampSchemaFixtureData.value("H008.response"),
                certificate = TimestampSchemaFixtureData.value("H008.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H009",
                response = TimestampSchemaFixtureData.value("H009.response"),
                certificate = TimestampSchemaFixtureData.value("H009.certificate"),
                rejection = TimestampResponseRejection.UNKNOWN_FAILURE_INFO,
            ),
            TimestampSchemaVector(
                id = "H010",
                response = TimestampSchemaFixtureData.value("H010.response"),
                certificate = TimestampSchemaFixtureData.value("H010.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
        )
}
