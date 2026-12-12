package kotlinxmlsigner.evidence.timestamp.response

/**
 * Token processing outcomes. Never retain caller input, parser diagnostics or provider messages.
 */
internal enum class TimestampResponseRejection {
    ALGORITHM_MISMATCH,
    AMBIGUOUS_SIGNER_CERTIFICATE,
    ATTRIBUTE_LIMIT,
    CERTIFICATE_LIMIT,
    CONTENT_DIGEST_MISMATCH,
    CONTENT_TYPE_MISMATCH,
    DEPTH_LIMIT,
    DISALLOWED_KEY,
    ESS_CERTIFICATE_MISMATCH,
    INPUT_LIMIT,
    INVALID_DER,
    INVALID_RESPONSE,
    INVALID_SIGNATURE,
    INVALID_TIME,
    INVALID_SIGNED_ATTRIBUTES,
    MATERIALIZATION_LIMIT,
    MISSING_SIGNER_CERTIFICATE,
    NODE_LIMIT,
    OID_LIMIT,
    PROVIDER_FAILURE,
    TIME_LIMIT,
    TOKEN_LIMIT,
    TSTINFO_LIMIT,
    UNKNOWN_STATUS,
    UNSUPPORTED_ALGORITHM,
    UNSUPPORTED_CONTENT_TYPE,
    UNSUPPORTED_ESS,
    UNSUPPORTED_REVOCATION_INFO,
    UNSUPPORTED_SIGNED_ATTRIBUTE,
    UNSUPPORTED_SIGNER_COUNT,
    UNSUPPORTED_UNSIGNED_ATTRIBUTES,
    UNSUPPORTED_VERSION,
}

internal class TimestampResponseException(val reason: TimestampResponseRejection) :
    IllegalArgumentException("Timestamp response rejected: ${reason.name}.")

internal fun rejectResponse(reason: TimestampResponseRejection): Nothing =
    throw TimestampResponseException(reason)
