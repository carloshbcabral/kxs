package kotlinxmlsigner

/**
 * One XML Object with a bare-ID Reference and SHA-256 digest. SignedInfo and Reference use
 * Exclusive C14N 1.0 without comments. Comments remain serialized but are not authenticated.
 */
public class XmlEnvelopingSignatureOptions(
    /** Explicit Object ID, validated with the caller's mandatory ID policy in the worker. */
    public val objectId: String,
    /** Explicit existing RSA/ECDSA method; the key never chooses the method. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
)
