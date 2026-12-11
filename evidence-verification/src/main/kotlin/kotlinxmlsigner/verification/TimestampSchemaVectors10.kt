package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors10 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H091",
                response = TimestampSchemaFixtureData.value("H091.response"),
                certificate = TimestampSchemaFixtureData.value("H091.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H092",
                response = TimestampSchemaFixtureData.value("H092.response"),
                certificate = TimestampSchemaFixtureData.value("H092.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_TSA_NAME,
            ),
            TimestampSchemaVector(
                id = "H093",
                response = TimestampSchemaFixtureData.value("H093.response"),
                certificate = TimestampSchemaFixtureData.value("H093.certificate"),
                rejection = TimestampResponseRejection.TSA_NAME_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H094",
                response = TimestampSchemaFixtureData.value("H094.response"),
                certificate = TimestampSchemaFixtureData.value("H094.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H095",
                response = TimestampSchemaFixtureData.value("H095.response"),
                certificate = TimestampSchemaFixtureData.value("H095.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H096",
                response = TimestampSchemaFixtureData.value("H096.response"),
                certificate = TimestampSchemaFixtureData.value("H096.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H097",
                response = TimestampSchemaFixtureData.value("H097.response"),
                certificate = TimestampSchemaFixtureData.value("H097.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H098",
                response = TimestampSchemaFixtureData.value("H098.response"),
                certificate = TimestampSchemaFixtureData.value("H098.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H099",
                response = TimestampSchemaFixtureData.value("H099.response"),
                certificate = TimestampSchemaFixtureData.value("H099.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H100",
                response = TimestampSchemaFixtureData.value("H100.response"),
                certificate = TimestampSchemaFixtureData.value("H100.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION,
            ),
        )
}
