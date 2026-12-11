package kotlinxmlsigner

import java.security.PublicKey

/**
 * Explicit old-signature identity, borrowed verification key and independent coverage requirement.
 *
 * The key must remain stable for the complete append operation. No key is discovered from XML. This
 * descriptor authorizes preservation of one signature, not trust or collective coverage.
 */
public class XmlPreservedSignatureRequirement(
    /** Explicit source location selecting the single old signature to preserve. */
    public val selection: XmlSignatureSelection.At,
    /** Borrowed old-signature verification key, kept stable until the append operation returns. */
    public val key: PublicKey,
    /** Independent old-signature coverage requirement; it never requests collective coverage. */
    public val requiredPayload: XmlPayloadRequirement,
)
