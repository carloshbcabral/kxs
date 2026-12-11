package kotlinxmlsigner.evidence.timestamp

private const val SHA_256_BYTES: Int = 32
private const val SHA_384_BYTES: Int = 48
private const val SHA_512_BYTES: Int = 64

/** Supported message-imprint algorithms; this codec does not calculate their digests. */
public enum class TimestampDigestAlgorithm(
    /** ASN.1 digest algorithm object identifier. */
    public val oid: String,
    /** Required number of message-imprint bytes. */
    public val digestLength: Int,
) {
    /** SHA-256 with a 32-byte message imprint. */
    SHA_256("2.16.840.1.101.3.4.2.1", SHA_256_BYTES),
    /** SHA-384 with a 48-byte message imprint. */
    SHA_384("2.16.840.1.101.3.4.2.2", SHA_384_BYTES),
    /** SHA-512 with a 64-byte message imprint. */
    SHA_512("2.16.840.1.101.3.4.2.3", SHA_512_BYTES),
}
