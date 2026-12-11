package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal object TimestampSchemaVectors9 {
    val values: List<TimestampSchemaVector> =
        listOf(
            TimestampSchemaVector(
                id = "H081",
                response = TimestampSchemaFixtureData.value("H081.response"),
                certificate = TimestampSchemaFixtureData.value("H081.certificate"),
                rejection = TimestampResponseRejection.INVALID_ACCURACY,
            ),
            TimestampSchemaVector(
                id = "H082",
                response = TimestampSchemaFixtureData.value("H082.response"),
                certificate = TimestampSchemaFixtureData.value("H082.certificate"),
                token = TimestampSchemaFixtureData.value("H082.token"),
                content = TimestampSchemaFixtureData.value("H082.content"),
                expected = TimestampSchemaExpected(accuracy = null),
            ),
            TimestampSchemaVector(
                id = "H083",
                response = TimestampSchemaFixtureData.value("H083.response"),
                certificate = TimestampSchemaFixtureData.value("H083.certificate"),
                token = TimestampSchemaFixtureData.value("H083.token"),
                content = TimestampSchemaFixtureData.value("H083.content"),
                expected =
                    TimestampSchemaExpected(
                        accuracy =
                            TimestampSchemaAccuracy(
                                seconds = 0L,
                                milliseconds = 1,
                                microseconds = 1,
                            ),
                    ),
            ),
            TimestampSchemaVector(
                id = "H084",
                response = TimestampSchemaFixtureData.value("H084.response"),
                certificate = TimestampSchemaFixtureData.value("H084.certificate"),
                token = TimestampSchemaFixtureData.value("H084.token"),
                content = TimestampSchemaFixtureData.value("H084.content"),
                expected = TimestampSchemaExpected(isOrdered = false),
            ),
            TimestampSchemaVector(
                id = "H085",
                response = TimestampSchemaFixtureData.value("H085.response"),
                certificate = TimestampSchemaFixtureData.value("H085.certificate"),
                token = TimestampSchemaFixtureData.value("H085.token"),
                content = TimestampSchemaFixtureData.value("H085.content"),
                expected = TimestampSchemaExpected(isNoncePresent = false),
            ),
            TimestampSchemaVector(
                id = "H086",
                response = TimestampSchemaFixtureData.value("H086.response"),
                certificate = TimestampSchemaFixtureData.value("H086.certificate"),
                token = TimestampSchemaFixtureData.value("H086.token"),
                content = TimestampSchemaFixtureData.value("H086.content"),
                expected = TimestampSchemaExpected(),
            ),
            TimestampSchemaVector(
                id = "H087",
                response = TimestampSchemaFixtureData.value("H087.response"),
                certificate = TimestampSchemaFixtureData.value("H087.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H088",
                response = TimestampSchemaFixtureData.value("H088.response"),
                certificate = TimestampSchemaFixtureData.value("H088.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampSchemaVector(
                id = "H089",
                response = TimestampSchemaFixtureData.value("H089.response"),
                certificate = TimestampSchemaFixtureData.value("H089.certificate"),
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampSchemaVector(
                id = "H090",
                response = TimestampSchemaFixtureData.value("H090.response"),
                certificate = TimestampSchemaFixtureData.value("H090.certificate"),
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
        )
}
