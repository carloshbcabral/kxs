package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors2 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H011",
                response = TimestampSchemaFixtureData.value("H011.response"),
                certificate = TimestampSchemaFixtureData.value("H011.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H012",
                response = TimestampSchemaFixtureData.value("H012.response"),
                certificate = TimestampSchemaFixtureData.value("H012.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H013",
                response = TimestampSchemaFixtureData.value("H013.response"),
                certificate = TimestampSchemaFixtureData.value("H013.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H014",
                response = TimestampSchemaFixtureData.value("H014.response"),
                certificate = TimestampSchemaFixtureData.value("H014.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H015",
                response = TimestampSchemaFixtureData.value("H015.response"),
                certificate = TimestampSchemaFixtureData.value("H015.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H016",
                response = TimestampSchemaFixtureData.value("H016.response"),
                certificate = TimestampSchemaFixtureData.value("H016.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H017",
                response = TimestampSchemaFixtureData.value("H017.response"),
                certificate = TimestampSchemaFixtureData.value("H017.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H018",
                response = TimestampSchemaFixtureData.value("H018.response"),
                certificate = TimestampSchemaFixtureData.value("H018.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H019",
                response = TimestampSchemaFixtureData.value("H019.response"),
                certificate = TimestampSchemaFixtureData.value("H019.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H020",
                response = TimestampSchemaFixtureData.value("H020.response"),
                certificate = TimestampSchemaFixtureData.value("H020.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
        )
}
