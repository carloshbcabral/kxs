package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors7 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H061",
                response = TimestampSchemaFixtureData.value("H061.response"),
                certificate = TimestampSchemaFixtureData.value("H061.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H062",
                response = TimestampSchemaFixtureData.value("H062.response"),
                certificate = TimestampSchemaFixtureData.value("H062.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H063",
                response = TimestampSchemaFixtureData.value("H063.response"),
                certificate = TimestampSchemaFixtureData.value("H063.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_VERSION,
            ),
            TimestampSchemaVector(
                id = "H064",
                response = TimestampSchemaFixtureData.value("H064.response"),
                certificate = TimestampSchemaFixtureData.value("H064.certificate"),
                rejection = TimestampResponseRejection.IMPRINT_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H065",
                response = TimestampSchemaFixtureData.value("H065.response"),
                certificate = TimestampSchemaFixtureData.value("H065.certificate"),
                rejection = TimestampResponseRejection.NONCE_LIMIT,
            ),
            TimestampSchemaVector(
                id = "H066",
                response = TimestampSchemaFixtureData.value("H066.response"),
                certificate = TimestampSchemaFixtureData.value("H066.certificate"),
                rejection = TimestampResponseRejection.NONCE_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H067",
                response = TimestampSchemaFixtureData.value("H067.response"),
                certificate = TimestampSchemaFixtureData.value("H067.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampSchemaVector(
                id = "H068",
                response = TimestampSchemaFixtureData.value("H068.response"),
                certificate = TimestampSchemaFixtureData.value("H068.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H069",
                response = TimestampSchemaFixtureData.value("H069.response"),
                certificate = TimestampSchemaFixtureData.value("H069.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H070",
                response = TimestampSchemaFixtureData.value("H070.response"),
                certificate = TimestampSchemaFixtureData.value("H070.certificate"),
                token = TimestampSchemaFixtureData.value("H070.token"),
                content = TimestampSchemaFixtureData.value("H070.content"),
                expected =
                    TimestampSchemaExpected(
                        time =
                            TimestampSchemaTime(instant = "2026-10-28T18:35:17Z", fraction = null),
                    ),
            ),
        )
}
