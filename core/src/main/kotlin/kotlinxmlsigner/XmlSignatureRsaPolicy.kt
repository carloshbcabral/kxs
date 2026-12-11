package kotlinxmlsigner

private const val MINIMUM_SIGNATURE_RSA_BITS: Int = 2_048
private const val MAXIMUM_SIGNATURE_RSA_BITS: Int = 8_192

/** Bounded first-API RSA policy; it cannot enable legacy keys below 2048 bits. */
public class XmlSignatureRsaPolicy(
    /** Minimum accepted modulus width, at least 2048 bits. */
    public val minimumBits: Int = MINIMUM_SIGNATURE_RSA_BITS,
    /** Maximum accepted modulus width, at most 8192 bits and not below the minimum. */
    public val maximumBits: Int = MAXIMUM_SIGNATURE_RSA_BITS,
) {
    init {
        require(minimumBits >= MINIMUM_SIGNATURE_RSA_BITS) {
            "minimumBits must be at least 2048."
        }
        require(maximumBits <= MAXIMUM_SIGNATURE_RSA_BITS) {
            "maximumBits must not exceed 8192."
        }
        require(maximumBits >= minimumBits) { "maximumBits must not be below minimumBits." }
    }
}
