package kotlinxmlsigner

/** Closed mirror of existing signature-engine rejection categories; mapping must be exhaustive. */
public enum class XmlSignatureRejection {
    /** Signature structure is not supported or well formed. */
    STRUCTURE,
    /** The required Signature location did not select the admitted Signature. */
    SIGNATURE_SELECTION,
    /** The SignatureMethod algorithm is unsupported. */
    UNSUPPORTED_SIGNATURE_ALGORITHM,
    /** The DigestMethod algorithm is unsupported. */
    UNSUPPORTED_DIGEST_ALGORITHM,
    /** The canonicalization algorithm is unsupported. */
    UNSUPPORTED_CANONICALIZATION,
    /** A Reference transform algorithm is unsupported. */
    UNSUPPORTED_TRANSFORM,
    /** Algorithm parameters are unsupported. */
    UNSUPPORTED_PARAMETERS,
    /** A Manifest is outside this verifier's admitted structure. */
    UNSUPPORTED_MANIFEST,
    /** A required lexical value is malformed. */
    MALFORMED_VALUE,
    /** DigestValue does not have its required encoding or width. */
    DIGEST_ENCODING,
    /** SignatureValue does not have its required encoding. */
    SIGNATURE_ENCODING,
    /** A lexical or decoded signature value exceeds its budget. */
    VALUE_LIMIT,
    /** The Reference count exceeds its budget. */
    REFERENCE_COUNT_LIMIT,
    /** A Reference's transform count exceeds its budget. */
    TRANSFORM_COUNT_LIMIT,
    /** Canonical SignedInfo exceeds its byte budget. */
    SIGNED_INFO_LIMIT,
    /** Reference digest input, canonical XML or admitted raw octets, exceeds its byte budget. */
    REFERENCE_BYTES_LIMIT,
    /** Aggregate canonical output exceeds its byte budget. */
    CANONICAL_BYTES_LIMIT,
    /** The supplied caller key has an unsupported type. */
    KEY_TYPE,
    /** The supplied RSA modulus is outside the admitted bounds. */
    KEY_SIZE,
    /** The decoded signature width does not match the admitted RSA key. */
    SIGNATURE_WIDTH,
    /** Signature processing failed without disclosing provider diagnostics. */
    SIGNATURE_PROCESSING_FAILURE,
    /** The required JCA algorithm was unavailable. */
    ALGORITHM_UNAVAILABLE,
    /** The supplied caller key could not be used. */
    KEY_UNUSABLE,
    /** The provider failed without disclosing its native cause or message. */
    PROVIDER_FAILURE,
    /** An external resource exceeds its independent owned-byte bound. */
    RESOURCE_BYTES_LIMIT,
    /** Aggregate raw digest input exceeds the detached operation's byte budget. */
    RESOURCE_DIGEST_BYTES_LIMIT,
    /** The detached operation has no remaining explicit resolver-call capacity. */
    RESOURCE_RESOLVER_CALL_LIMIT,
    /** The explicit application resolver failed without disclosing its exception or message. */
    RESOURCE_RESOLUTION_FAILURE,
    /** The signed first certificate digest differs from the supplied DER certificate. */
    SIGNING_CERTIFICATE_MISMATCH,
}
