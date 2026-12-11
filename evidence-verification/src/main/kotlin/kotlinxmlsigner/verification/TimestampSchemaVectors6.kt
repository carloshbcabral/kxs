package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors6 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H051",
                response = TimestampSchemaFixtureData.value("H051.response"),
                certificate = TimestampSchemaFixtureData.value("H051.certificate"),
                rejection = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H052",
                response = TimestampSchemaFixtureData.value("H052.response"),
                certificate = TimestampSchemaFixtureData.value("H052.certificate"),
                rejection = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H053",
                response = TimestampSchemaFixtureData.value("H053.response"),
                certificate = TimestampSchemaFixtureData.value("H053.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H054",
                response = TimestampSchemaFixtureData.value("H054.response"),
                certificate = TimestampSchemaFixtureData.value("H054.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H055",
                response = TimestampSchemaFixtureData.value("H055.response"),
                certificate = TimestampSchemaFixtureData.value("H055.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H056",
                response = TimestampSchemaFixtureData.value("H056.response"),
                certificate = TimestampSchemaFixtureData.value("H056.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H057",
                response = TimestampSchemaFixtureData.value("H057.response"),
                certificate = TimestampSchemaFixtureData.value("H057.certificate"),
                token = TimestampSchemaFixtureData.value("H057.token"),
                content = TimestampSchemaFixtureData.value("H057.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H058",
                response = TimestampSchemaFixtureData.value("H058.response"),
                certificate = TimestampSchemaFixtureData.value("H058.certificate"),
                token = TimestampSchemaFixtureData.value("H058.token"),
                content = TimestampSchemaFixtureData.value("H058.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H059",
                response = TimestampSchemaFixtureData.value("H059.response"),
                certificate = TimestampSchemaFixtureData.value("H059.certificate"),
                rejection = TimestampResponseRejection.ALGORITHM_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H060",
                response = TimestampSchemaFixtureData.value("H060.response"),
                certificate = TimestampSchemaFixtureData.value("H060.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
        )
}
