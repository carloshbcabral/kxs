package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors5 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H041",
                response = TimestampSchemaFixtureData.value("H041.response"),
                certificate = TimestampSchemaFixtureData.value("H041.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H042",
                response = TimestampSchemaFixtureData.value("H042.response"),
                certificate = TimestampSchemaFixtureData.value("H042.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ESS,
            ),
            TimestampSchemaVector(
                id = "H043",
                response = TimestampSchemaFixtureData.value("H043.response"),
                certificate = TimestampSchemaFixtureData.value("H043.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ESS,
            ),
            TimestampSchemaVector(
                id = "H044",
                response = TimestampSchemaFixtureData.value("H044.response"),
                certificate = TimestampSchemaFixtureData.value("H044.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H045",
                response = TimestampSchemaFixtureData.value("H045.response"),
                certificate = TimestampSchemaFixtureData.value("H045.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H046",
                response = TimestampSchemaFixtureData.value("H046.response"),
                certificate = TimestampSchemaFixtureData.value("H046.certificate"),
                rejection = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H047",
                response = TimestampSchemaFixtureData.value("H047.response"),
                certificate = TimestampSchemaFixtureData.value("H047.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ESS,
            ),
            TimestampSchemaVector(
                id = "H048",
                response = TimestampSchemaFixtureData.value("H048.response"),
                certificate = TimestampSchemaFixtureData.value("H048.certificate"),
                token = TimestampSchemaFixtureData.value("H048.token"),
                content = TimestampSchemaFixtureData.value("H048.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H049",
                response = TimestampSchemaFixtureData.value("H049.response"),
                certificate = TimestampSchemaFixtureData.value("H049.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H050",
                response = TimestampSchemaFixtureData.value("H050.response"),
                certificate = TimestampSchemaFixtureData.value("H050.certificate"),
                rejection = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH,
            ),
        )
}
