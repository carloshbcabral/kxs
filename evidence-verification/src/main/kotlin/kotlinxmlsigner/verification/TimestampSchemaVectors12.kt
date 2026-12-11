package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors12 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H111",
                response = TimestampSchemaFixtureData.value("H111.response"),
                certificate = TimestampSchemaFixtureData.value("H111.certificate"),
                rejection = TimestampResponseRejection.TSA_NAME_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H112",
                response = TimestampSchemaFixtureData.value("H112.response"),
                certificate = TimestampSchemaFixtureData.value("H112.certificate"),
                rejection = TimestampResponseRejection.TSA_NAME_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H113",
                response = TimestampSchemaFixtureData.value("H113.response"),
                certificate = TimestampSchemaFixtureData.value("H113.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H114",
                response = TimestampSchemaFixtureData.value("H114.response"),
                certificate = TimestampSchemaFixtureData.value("H114.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H115",
                response = TimestampSchemaFixtureData.value("H115.response"),
                certificate = TimestampSchemaFixtureData.value("H115.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampSchemaVector(
                id = "H116",
                response = TimestampSchemaFixtureData.value("H116.response"),
                certificate = TimestampSchemaFixtureData.value("H116.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H117",
                response = TimestampSchemaFixtureData.value("H117.response"),
                certificate = TimestampSchemaFixtureData.value("H117.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H118",
                response = TimestampSchemaFixtureData.value("H118.response"),
                certificate = TimestampSchemaFixtureData.value("H118.certificate"),
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
            TimestampSchemaVector(
                id = "H119",
                response = TimestampSchemaFixtureData.value("H119.response"),
                certificate = TimestampSchemaFixtureData.value("H119.certificate"),
                token = TimestampSchemaFixtureData.value("H119.token"),
                content = TimestampSchemaFixtureData.value("H119.content"),
                expected = TimestampSchemaExpected(),
            ),
        )
}
