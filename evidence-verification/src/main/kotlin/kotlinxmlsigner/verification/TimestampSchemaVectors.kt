package kotlinxmlsigner.verification

internal object TimestampSchemaVectors {
    fun all(): List<TimestampSchemaVector> =
        TimestampSchemaVectors1.values +
            TimestampSchemaVectors2.values +
            TimestampSchemaVectors3.values +
            TimestampSchemaVectors4.values +
            TimestampSchemaVectors5.values +
            TimestampSchemaVectors6.values +
            TimestampSchemaVectors7.values +
            TimestampSchemaVectors8.values +
            TimestampSchemaVectors9.values +
            TimestampSchemaVectors10.values +
            TimestampSchemaVectors11.values +
            TimestampSchemaVectors12.values
}
