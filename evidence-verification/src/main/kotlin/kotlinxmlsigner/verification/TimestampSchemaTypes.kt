package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

private const val SCHEMA_ACCURACY_MICROS: Int = 999

internal data class TimestampSchemaTime(
    val instant: String = "2026-10-28T18:35:17.528276Z",
    val fraction: String? = "528276",
)

internal data class TimestampSchemaAccuracy(
    val seconds: Long = 1L,
    val milliseconds: Int = 1,
    val microseconds: Int = SCHEMA_ACCURACY_MICROS,
)

internal data class TimestampSchemaExpected(
    val time: TimestampSchemaTime = TimestampSchemaTime(),
    val accuracy: TimestampSchemaAccuracy? = TimestampSchemaAccuracy(),
    val isOrdered: Boolean = true,
    val isNoncePresent: Boolean = true,
)

internal data class TimestampSchemaVector(
    val id: String,
    val response: String,
    val certificate: String,
    val token: String? = null,
    val content: String? = null,
    val rejection: TimestampResponseRejection? = null,
    val expected: TimestampSchemaExpected = TimestampSchemaExpected(),
    val isCertificateSupplied: Boolean = false,
)
