package kotlinxmlsigner.internal.signature

/** Format failures do not establish a cryptographic signature mismatch. */
internal enum class EcdsaFormatRejection {
    INPUT_LIMIT,
    OUTPUT_LIMIT,
    INVALID_DER,
    INVALID_XML_LENGTH,
    INVALID_COMPONENT,
    NATIVE_FAILURE,
}

internal class EcdsaFormatException(val reason: EcdsaFormatRejection) :
    IllegalArgumentException("ECDSA signature format rejected: ${reason.name}.")

internal fun rejectEcdsaFormat(reason: EcdsaFormatRejection): Nothing =
    throw EcdsaFormatException(reason)
