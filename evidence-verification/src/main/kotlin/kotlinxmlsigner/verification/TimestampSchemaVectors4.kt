package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors4 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H031",
                response = TimestampSchemaFixtureData.value("H031.response"),
                certificate = TimestampSchemaFixtureData.value("H031.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H032",
                response = TimestampSchemaFixtureData.value("H032.response"),
                certificate = TimestampSchemaFixtureData.value("H032.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H033",
                response = TimestampSchemaFixtureData.value("H033.response"),
                certificate = TimestampSchemaFixtureData.value("H033.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H034",
                response = TimestampSchemaFixtureData.value("H034.response"),
                certificate = TimestampSchemaFixtureData.value("H034.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H035",
                response = TimestampSchemaFixtureData.value("H035.response"),
                certificate = TimestampSchemaFixtureData.value("H035.certificate"),
                rejection = TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE,
            ),
            TimestampSchemaVector(
                id = "H036",
                response = TimestampSchemaFixtureData.value("H036.response"),
                certificate = TimestampSchemaFixtureData.value("H036.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H037",
                response = TimestampSchemaFixtureData.value("H037.response"),
                certificate = TimestampSchemaFixtureData.value("H037.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_UNSIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H038",
                response = TimestampSchemaFixtureData.value("H038.response"),
                certificate = TimestampSchemaFixtureData.value("H038.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H039",
                response = TimestampSchemaFixtureData.value("H039.response"),
                certificate = TimestampSchemaFixtureData.value("H039.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampSchemaVector(
                id = "H040",
                response = TimestampSchemaFixtureData.value("H040.response"),
                certificate = TimestampSchemaFixtureData.value("H040.certificate"),
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
        )
}
