package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors8 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H071",
                response = TimestampSchemaFixtureData.value("H071.response"),
                certificate = TimestampSchemaFixtureData.value("H071.certificate"),
                token = TimestampSchemaFixtureData.value("H071.token"),
                content = TimestampSchemaFixtureData.value("H071.content"),
                expected =
                    TimestampSchemaExpected(
                        time =
                            TimestampSchemaTime(
                                instant = "2026-10-28T18:35:17.123456789Z",
                                fraction = "1234567891234",
                            ),
                    ),
            ),
            TimestampSchemaVector(
                id = "H072",
                response = TimestampSchemaFixtureData.value("H072.response"),
                certificate = TimestampSchemaFixtureData.value("H072.certificate"),
                rejection = TimestampResponseRejection.INVALID_TIME,
            ),
            TimestampSchemaVector(
                id = "H073",
                response = TimestampSchemaFixtureData.value("H073.response"),
                certificate = TimestampSchemaFixtureData.value("H073.certificate"),
                rejection = TimestampResponseRejection.TIME_LIMIT,
            ),
            TimestampSchemaVector(
                id = "H074",
                response = TimestampSchemaFixtureData.value("H074.response"),
                certificate = TimestampSchemaFixtureData.value("H074.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampSchemaVector(
                id = "H075",
                response = TimestampSchemaFixtureData.value("H075.response"),
                certificate = TimestampSchemaFixtureData.value("H075.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H076",
                response = TimestampSchemaFixtureData.value("H076.response"),
                certificate = TimestampSchemaFixtureData.value("H076.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H077",
                response = TimestampSchemaFixtureData.value("H077.response"),
                certificate = TimestampSchemaFixtureData.value("H077.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H078",
                response = TimestampSchemaFixtureData.value("H078.response"),
                certificate = TimestampSchemaFixtureData.value("H078.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H079",
                response = TimestampSchemaFixtureData.value("H079.response"),
                certificate = TimestampSchemaFixtureData.value("H079.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H080",
                response = TimestampSchemaFixtureData.value("H080.response"),
                certificate = TimestampSchemaFixtureData.value("H080.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
        )
}
