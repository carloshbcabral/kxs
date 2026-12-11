package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors3 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H021",
                response = TimestampSchemaFixtureData.value("H021.response"),
                certificate = TimestampSchemaFixtureData.value("H021.certificate"),
                rejection = TimestampResponseRejection.ALGORITHM_MISMATCH,
            ),
            TimestampSchemaVector(
                id = "H022",
                response = TimestampSchemaFixtureData.value("H022.response"),
                certificate = TimestampSchemaFixtureData.value("H022.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H023",
                response = TimestampSchemaFixtureData.value("H023.response"),
                certificate = TimestampSchemaFixtureData.value("H023.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H024",
                response = TimestampSchemaFixtureData.value("H024.response"),
                certificate = TimestampSchemaFixtureData.value("H024.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
            TimestampSchemaVector(
                id = "H025",
                response = TimestampSchemaFixtureData.value("H025.response"),
                certificate = TimestampSchemaFixtureData.value("H025.certificate"),
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
            TimestampSchemaVector(
                id = "H026",
                response = TimestampSchemaFixtureData.value("H026.response"),
                certificate = TimestampSchemaFixtureData.value("H026.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H027",
                response = TimestampSchemaFixtureData.value("H027.response"),
                certificate = TimestampSchemaFixtureData.value("H027.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H028",
                response = TimestampSchemaFixtureData.value("H028.response"),
                certificate = TimestampSchemaFixtureData.value("H028.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H029",
                response = TimestampSchemaFixtureData.value("H029.response"),
                certificate = TimestampSchemaFixtureData.value("H029.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H030",
                response = TimestampSchemaFixtureData.value("H030.response"),
                certificate = TimestampSchemaFixtureData.value("H030.certificate"),
                rejection = TimestampResponseRejection.CERTREQ_MISMATCH,
                isCertificateSupplied = true,
            ),
        )
}
