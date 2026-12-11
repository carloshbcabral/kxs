package kotlinxmlsigner.internal.signature

/** Fixed small format bounds may be reduced by an operation, including to zero. */
internal data class EcdsaFormatLimits(
    val maxInputBytes: Int = ECDSA_FORMAT_MAX_BYTES,
    val maxOutputBytes: Int = ECDSA_FORMAT_MAX_BYTES,
) {
    init {
        require(maxInputBytes in 0..ECDSA_FORMAT_MAX_BYTES)
        require(maxOutputBytes in 0..ECDSA_FORMAT_MAX_BYTES)
    }
}

internal const val ECDSA_FORMAT_MAX_BYTES: Int = 144
