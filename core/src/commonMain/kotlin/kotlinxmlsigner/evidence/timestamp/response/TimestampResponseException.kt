package kotlinxmlsigner.evidence.timestamp.response

/**
 * Token processing outcomes. Never retain caller input, parser diagnostics or provider messages.
 */
internal enum class TimestampResponseRejection {
    ALGORITHM_MISMATCH,
    AMBIGUOUS_SIGNER_CERTIFICATE,
    ATTRIBUTE_LIMIT,
    CERTIFICATE_LIMIT,
    CERTREQ_MISMATCH,
    CONTENT_DIGEST_MISMATCH,
    CONTENT_TYPE_MISMATCH,
    DEPTH_LIMIT,
    DISALLOWED_KEY,
    ESS_CERTIFICATE_MISMATCH,
    IMPRINT_MISMATCH,
    INPUT_LIMIT,
    INVALID_ACCURACY,
    INVALID_DER,
    INVALID_POLICY,
    INVALID_RESPONSE,
    INVALID_SIGNATURE,
    INVALID_SIGNED_ATTRIBUTES,
    INVALID_TIME,
    INVALID_TSA_KEY_USAGE,
    INVALID_TSA_PURPOSE,
    MATERIALIZATION_LIMIT,
    MISSING_SIGNER_CERTIFICATE,
    NODE_LIMIT,
    NONCE_LIMIT,
    NONCE_MISMATCH,
    OID_LIMIT,
    POLICY_LIMIT,
    POLICY_MISMATCH,
    PROVIDER_FAILURE,
    STATUS_LIMIT,
    STATUS_TOKEN_MISMATCH,
    TIME_LIMIT,
    TOKEN_LIMIT,
    TSA_NAME_MISMATCH,
    TSTINFO_LIMIT,
    UNKNOWN_FAILURE_INFO,
    UNKNOWN_STATUS,
    UNSUPPORTED_ALGORITHM,
    UNSUPPORTED_CONTENT_TYPE,
    UNSUPPORTED_CRITICAL_EXTENSION,
    UNSUPPORTED_ESS,
    UNSUPPORTED_REVOCATION_INFO,
    UNSUPPORTED_SIGNED_ATTRIBUTE,
    UNSUPPORTED_SIGNER_COUNT,
    UNSUPPORTED_TSA_NAME,
    UNSUPPORTED_UNSIGNED_ATTRIBUTES,
    UNSUPPORTED_VERSION,
}

internal class TimestampResponseException(val reason: TimestampResponseRejection) :
    IllegalArgumentException("Timestamp response rejected: ${reason.name}.")

internal fun rejectResponse(reason: TimestampResponseRejection): Nothing =
    throw TimestampResponseException(reason)
