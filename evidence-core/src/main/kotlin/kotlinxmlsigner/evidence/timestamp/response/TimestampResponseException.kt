package kotlinxmlsigner.evidence.timestamp.response

/** Stable rejection categories without supplied values, parser diagnostics or nested causes. */
public enum class TimestampResponseRejection {
    /** A native DER envelope or scalar is invalid or noncanonical. */
    INVALID_DER,
    /** The declared response/CMS/TSTInfo schema is invalid. */
    INVALID_RESPONSE,
    /** The response status is unknown. */
    UNKNOWN_STATUS,
    /** The response contains an unknown failure-information bit. */
    UNKNOWN_FAILURE_INFO,
    /** Status and token presence contradict one another. */
    STATUS_TOKEN_MISMATCH,
    /** A syntax version is outside this increment. */
    UNSUPPORTED_VERSION,
    /** CMS content types do not select SignedData and TSTInfo. */
    UNSUPPORTED_CONTENT_TYPE,
    /** This profile requires exactly one TSA signer. */
    UNSUPPORTED_SIGNER_COUNT,
    /** Mandatory attributes, their cardinalities or encodings are invalid. */
    INVALID_SIGNED_ATTRIBUTES,
    /** A signed attribute is outside the implemented closed profile. */
    UNSUPPORTED_SIGNED_ATTRIBUTE,
    /** Unimplemented unsigned attributes are not silently discarded. */
    UNSUPPORTED_UNSIGNED_ATTRIBUTES,
    /** The signed content type contradicts encapsulated content. */
    CONTENT_TYPE_MISMATCH,
    /** The independently computed content digest does not match its signed attribute. */
    CONTENT_DIGEST_MISMATCH,
    /** No exact signer certificate is available. */
    MISSING_SIGNER_CERTIFICATE,
    /** More than one distinct certificate remains an exact signer candidate. */
    AMBIGUOUS_SIGNER_CERTIFICATE,
    /** ESS does not identify the actual signer certificate. */
    ESS_CERTIFICATE_MISMATCH,
    /** An ESS version or additional constraint is not implemented. */
    UNSUPPORTED_ESS,
    /** The certificate does not meet the dedicated critical TSA-purpose profile. */
    INVALID_TSA_PURPOSE,
    /** KeyUsage does not permit the timestamp signature. */
    INVALID_TSA_KEY_USAGE,
    /** A supplied TSA name does not match the selected certificate. */
    TSA_NAME_MISMATCH,
    /** A TSA GeneralName form is not implemented. */
    UNSUPPORTED_TSA_NAME,
    /** A digest, signature or key algorithm is outside the implemented profile. */
    UNSUPPORTED_ALGORITHM,
    /** Algorithm identifiers or protected parameters contradict one another. */
    ALGORITHM_MISMATCH,
    /** The public key is outside the bounded operational profile. */
    DISALLOWED_KEY,
    /** The platform signature verifier rejected the signature. */
    INVALID_SIGNATURE,
    /** The token imprint does not match the expected request. */
    IMPRINT_MISMATCH,
    /** The token nonce does not match the expected request or unsigned profile. */
    NONCE_MISMATCH,
    /** The requested/accepted policy does not match the token. */
    POLICY_MISMATCH,
    /** A caller-supplied policy identifier is invalid. */
    INVALID_POLICY,
    /** Certificate presence contradicts the expected request's certReq. */
    CERTREQ_MISMATCH,
    /** An unimplemented critical extension prevents authentication. */
    UNSUPPORTED_CRITICAL_EXTENSION,
    /** Embedded revocation information is not validated by this increment. */
    UNSUPPORTED_REVOCATION_INFO,
    /** The complete input exceeds its byte budget. */
    INPUT_LIMIT,
    /** The CMS token exceeds its byte budget. */
    TOKEN_LIMIT,
    /** The TSTInfo content exceeds its byte budget. */
    TSTINFO_LIMIT,
    /** Certificate count or individual/aggregate bytes exceed their budgets. */
    CERTIFICATE_LIMIT,
    /** Signed-attribute count or values exceed their budgets. */
    ATTRIBUTE_LIMIT,
    /** Actual constructed wire depth exceeds its budget. */
    DEPTH_LIMIT,
    /** Actual constructed wire node count exceeds its budget. */
    NODE_LIMIT,
    /** A policy collection or text value exceeds its budget. */
    POLICY_LIMIT,
    /** A native object identifier exceeds the bounded text profile. */
    OID_LIMIT,
    /** The nonce magnitude exceeds this request-compatible profile. */
    NONCE_LIMIT,
    /** A status string exceeds the bounded aggregate text profile. */
    STATUS_LIMIT,
    /** A time value exceeds the exact fractional-time profile. */
    TIME_LIMIT,
    /** The time type, value or DER minimality is invalid. */
    INVALID_TIME,
    /** Accuracy values are invalid or outside the bounded scalar profile. */
    INVALID_ACCURACY,
}

/** Safe structured response rejection; no attacker-controlled cause or diagnostic is retained. */
public class TimestampResponseException(
    /** Stable reason for rejection. */
    public val reason: TimestampResponseRejection,
) : IllegalArgumentException("Timestamp response rejected: ${reason.name}.")

internal fun rejectResponse(reason: TimestampResponseRejection): Nothing =
    throw TimestampResponseException(reason)
