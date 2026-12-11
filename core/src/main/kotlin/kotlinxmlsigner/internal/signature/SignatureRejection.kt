package kotlinxmlsigner.internal.signature

/** Safe operation failures; never includes XML, key material or provider exception messages. */
internal enum class SignatureRejection {
    STRUCTURE,
    SIGNATURE_SELECTION,
    UNSUPPORTED_SIGNATURE_ALGORITHM,
    UNSUPPORTED_DIGEST_ALGORITHM,
    UNSUPPORTED_CANONICALIZATION,
    UNSUPPORTED_TRANSFORM,
    UNSUPPORTED_PARAMETERS,
    UNSUPPORTED_MANIFEST,
    MALFORMED_VALUE,
    DIGEST_ENCODING,
    SIGNATURE_ENCODING,
    VALUE_LIMIT,
    REFERENCE_COUNT_LIMIT,
    TRANSFORM_COUNT_LIMIT,
    SIGNED_INFO_LIMIT,
    REFERENCE_BYTES_LIMIT,
    CANONICAL_BYTES_LIMIT,
    KEY_TYPE,
    KEY_SIZE,
    SIGNATURE_WIDTH,
    SIGNATURE_PROCESSING_FAILURE,
    ALGORITHM_UNAVAILABLE,
    KEY_UNUSABLE,
    PROVIDER_FAILURE,
    RESOURCE_BYTES_LIMIT,
    RESOURCE_DIGEST_BYTES_LIMIT,
    RESOURCE_RESOLVER_CALL_LIMIT,
    RESOURCE_RESOLUTION_FAILURE,
    SIGNING_CERTIFICATE_MISMATCH,
}

internal class SignatureOperationException(val reason: SignatureRejection) :
    IllegalArgumentException("XML signature rejected: ${reason.name}.")

internal fun rejectSignature(reason: SignatureRejection): Nothing =
    throw SignatureOperationException(reason)
