package kotlinxmlsigner

import kotlinxmlsigner.internal.detached.OpaqueExternalResourceSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms

/** Owned raw octets authenticated by one Reference; this is not XML coverage or signer trust. */
public class XmlProtectedOctets
internal constructor(
    private val resource: OpaqueExternalResourceSnapshot,
    digest: ByteArray,
) {
    private val digestValue: ByteArray = digest.copyOf()

    init {
        require(digestValue.size == SignatureAlgorithms.SHA256_BYTES) {
            "Protected octets require the complete SHA-256 digest."
        }
    }

    /** Exact logical Reference URI bound to these owned bytes. */
    public val referenceUri: String
        get() = resource.referenceUri

    /** Actual raw byte count; zero is a present resource. */
    public val size: Int
        get() = resource.size

    /** Fresh defensive copy of the owned bytes; no resolver or XML parser is invoked. */
    public val bytes: ByteArray
        get() = resource.copyBytes()

    /** Fresh defensive copy of the SHA-256 digest of the exact owned raw bytes. */
    public val sha256Digest: ByteArray
        get() = digestValue.copyOf()
}
