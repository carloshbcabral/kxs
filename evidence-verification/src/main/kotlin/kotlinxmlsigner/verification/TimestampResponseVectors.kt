package kotlinxmlsigner.verification

internal const val RESPONSE_POLICY: String = "1.2.3.4"
internal const val RESPONSE_MATRIX: String = "timestamp-response-authentication-v3"
internal const val RESPONSE_MATRIX_SHA256: String =
    "1785d5679c7e426ae3aa2517fb855cd0816069290ca71bdbe255d53d8a34f9bd"
internal const val RESPONSE_COUNT: Int = 95

internal object TimestampResponseVectors {
    fun all(): List<TimestampResponseVector> =
        TimestampResponseVectors1.values +
            TimestampResponseVectors2.values +
            TimestampResponseVectors3.values +
            TimestampResponseVectors4.values +
            TimestampResponseVectors5.values +
            TimestampResponseVectors6.values +
            TimestampResponseVectors7.values +
            TimestampResponseVectors8.values +
            TimestampResponseVectors9.values +
            TimestampResponseVectors10.values
}
