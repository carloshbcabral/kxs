package kotlinxmlsigner.evidence.timestamp

/** Rejection categories for the bounded RFC 3161 request profile. */
internal enum class TimestampRequestRejection {
    /** Native DER envelope or field-scalar validation failed. */
    INVALID_DER,
    /** A required field, its type, cardinality or schema position is invalid. */
    INVALID_REQUEST,
    /** The request does not use version 1. */
    UNSUPPORTED_VERSION,
    /** The imprint algorithm is outside the implemented SHA2 profile. */
    UNSUPPORTED_ALGORITHM,
    /** SHA2 parameters are neither absent nor a native-validated NULL. */
    INVALID_ALGORITHM_PARAMETERS,
    /** The digest length differs from the selected algorithm's fixed length. */
    DIGEST_LENGTH,
    /** The nonce is empty or its wire INTEGER is negative. */
    INVALID_NONCE,
    /** The nonce magnitude exceeds the applicable byte budget. */
    NONCE_LIMIT,
    /** A supplied textual policy does not form a supported object identifier. */
    INVALID_POLICY,
    /** The requested policy exceeds its applicable textual budget. */
    POLICY_LIMIT,
    /** Request extensions are outside the implemented profile. */
    UNSUPPORTED_EXTENSIONS,
    /** The complete encoded input exceeds its wire-byte budget. */
    INPUT_LIMIT,
    /** The complete encoded result would exceed its output-byte budget. */
    OUTPUT_LIMIT,
    /** The actual constructed request tree exceeds its model-depth budget. */
    DEPTH_LIMIT,
    /** The materialized tree, including inferred content, exceeds its independent limit. */
    MATERIALIZATION_LIMIT,
    /** A DEFAULT FALSE certReq component was explicitly encoded. */
    DER_DEFAULT_PRESENT,
}

/**
 * Safe structured request failure. Supplied input and native exception details are never retained.
 * Coroutine cancellation propagates separately from this exception.
 */
internal class TimestampRequestException(
    /** Stable rejection category without supplied digest, nonce, policy or DER content. */
    val reason: TimestampRequestRejection,
) : IllegalArgumentException("Timestamp request rejected: ${reason.name}.")

internal fun rejectRequest(reason: TimestampRequestRejection): Nothing =
    throw TimestampRequestException(reason)
