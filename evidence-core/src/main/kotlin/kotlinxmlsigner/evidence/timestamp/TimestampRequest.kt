package kotlinxmlsigner.evidence.timestamp

/**
 * Immutable data for a version 1 RFC 3161 request. This model carries no verified timestamp or
 * trust.
 *
 * [digest] is an already calculated SHA2 message imprint. [nonce] is an optional unsigned
 * big-endian magnitude of 1..32 bytes; zero is permitted structurally and provides no
 * entropy/freshness guarantee. Callers provide any required random generation and retain the
 * expected nonce for response checking. [requestedPolicy] is an optional native object-identifier
 * representation, limited to 128 characters; its syntax is validated by the encoder in its worker.
 * Decoding returns canonical dotted text. [requestCertificate] asks the TSA to include its signing
 * certificate; it does not establish trust.
 *
 * All size checks precede byte-array copying. Byte-array arguments and property results are copied.
 */
public class TimestampRequest(
    /** Supported algorithm identifying the supplied digest bytes. */
    public val algorithm: TimestampDigestAlgorithm,
    digest: ByteArray,
    /** Optional TSA policy identifier, validated natively when encoded. */
    public val requestedPolicy: String? = null,
    nonce: ByteArray? = null,
    /** Whether the TSA is asked to include its signing certificate. */
    // An explicit request option; the name mirrors the protocol's certReq semantics.
    @Suppress("BooleanPropertyNaming") public val requestCertificate: Boolean = false,
) {
    private val ownedDigest: ByteArray
    private val ownedNonce: ByteArray?

    init {
        if (digest.size != algorithm.digestLength) {
            rejectRequest(TimestampRequestRejection.DIGEST_LENGTH)
        }
        if (nonce != null && nonce.isEmpty()) {
            rejectRequest(TimestampRequestRejection.INVALID_NONCE)
        }
        if (nonce != null && nonce.size > REQUEST_NONCE_CEILING) {
            rejectRequest(TimestampRequestRejection.NONCE_LIMIT)
        }
        if (requestedPolicy != null && requestedPolicy.length > REQUEST_POLICY_CEILING) {
            rejectRequest(TimestampRequestRejection.POLICY_LIMIT)
        }
        ownedDigest = digest.copyOf()
        ownedNonce = nonce?.copyOf()
    }

    /** Caller-owned exact message-imprint bytes. Their content is opaque. */
    public val digest: ByteArray
        get() = ownedDigest.copyOf()

    /** Caller-owned unsigned nonce magnitude, or null when the request has no nonce. */
    public val nonce: ByteArray?
        get() = ownedNonce?.copyOf()
}
