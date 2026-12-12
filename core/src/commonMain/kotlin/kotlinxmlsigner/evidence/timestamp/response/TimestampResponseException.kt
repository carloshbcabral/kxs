package kotlinxmlsigner.evidence.timestamp.response

/** Token parsing outcomes. Never retain caller input, parser diagnostics or provider messages. */
internal enum class TimestampResponseRejection {
    ALGORITHM_MISMATCH,
    ATTRIBUTE_LIMIT,
    CERTIFICATE_LIMIT,
    CONTENT_DIGEST_MISMATCH,
    CONTENT_TYPE_MISMATCH,
    DEPTH_LIMIT,
    ESS_CERTIFICATE_MISMATCH,
    INVALID_DER,
    INVALID_RESPONSE,
    INVALID_SIGNATURE,
    INVALID_SIGNED_ATTRIBUTES,
    MATERIALIZATION_LIMIT,
    NODE_LIMIT,
    OID_LIMIT,
    PROVIDER_FAILURE,
    TIME_LIMIT,
    TOKEN_LIMIT,
    TSTINFO_LIMIT,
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
