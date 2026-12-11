package kotlinxmlsigner

/**
 * One exact external octet-stream Reference with SHA-256 and parameter-free Exclusive SignedInfo.
 */
public class XmlDetachedSignatureOptions(
    /**
     * Already escaped absolute ASCII URI; validated without fetching or normalization in the
     * worker.
     */
    public val referenceUri: String,
    /** Explicit existing method; no signature algorithm is inferred from a key. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
)

/**
 * Independent application expectation for the exact external Reference, without URI equivalences.
 */
public class XmlDetachedPayloadRequirement(
    /**
     * Exact expected URI; relative names, fragments and raw IRIs are outside this bounded profile.
     */
    public val referenceUri: String,
)
