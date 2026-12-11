package kotlinxmlsigner.evidence.timestamp

internal const val REQUEST_WIRE_CEILING: Int = 16_384
internal const val REQUEST_DEPTH_CEILING: Int = 8
internal const val REQUEST_NONCE_CEILING: Int = 32
internal const val REQUEST_POLICY_CEILING: Int = 128

/**
 * Per-operation request budgets. Every value is non-negative and may reduce its fixed profile
 * ceiling. These limits are not budgets for timestamp responses, certificates or revocation
 * evidence.
 *
 * Native parsing materializes a wire-bounded tree before the separate depth check. Primitive digest
 * octets are opaque and are not counted as nested ASN.1 even if their content resembles DER.
 */
public class TimestampRequestLimits(
    /**
     * Maximum complete DER input bytes, from 0 through 16384; checked before copying or parsing.
     */
    public val maxInputBytes: Int = REQUEST_WIRE_CEILING,
    /** Maximum encoded result bytes, from 0 through 16384; checked before materializing output. */
    public val maxOutputBytes: Int = REQUEST_WIRE_CEILING,
    /**
     * Maximum model depth, from 0 through 8. The root has depth 1 and ordinary fields count as
     * nodes.
     */
    public val maxDepth: Int = REQUEST_DEPTH_CEILING,
    /**
     * Maximum supplied unsigned nonce-magnitude bytes, from 0 through 32; absence remains allowed.
     */
    public val maxNonceBytes: Int = REQUEST_NONCE_CEILING,
    /** Maximum requested-policy text characters, from 0 through 128; absence remains allowed. */
    public val maxPolicyCharacters: Int = REQUEST_POLICY_CEILING,
) {
    init {
        require(maxInputBytes in 0..REQUEST_WIRE_CEILING) {
            "maxInputBytes exceeds the request profile."
        }
        require(maxOutputBytes in 0..REQUEST_WIRE_CEILING) {
            "maxOutputBytes exceeds the request profile."
        }
        require(maxDepth in 0..REQUEST_DEPTH_CEILING) { "maxDepth exceeds the request profile." }
        require(maxNonceBytes in 0..REQUEST_NONCE_CEILING) {
            "maxNonceBytes exceeds the request profile."
        }
        require(maxPolicyCharacters in 0..REQUEST_POLICY_CEILING) {
            "maxPolicyCharacters exceeds the request profile."
        }
    }
}
