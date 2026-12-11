package kotlinxmlsigner

/**
 * Immutable new-signature, preservation and receipt-budget descriptors for one sibling append.
 *
 * The preservation key is borrowed and must remain stable until the operation returns. It is not
 * retained in the creation result. No descriptor requests signer trust or collective coverage.
 */
public class XmlAppendSameDocumentSignatureOptions(
    /** Immutable target and algorithm options for the newly appended signature. */
    public val newSignature: XmlSameDocumentSignatureOptions,
    /** Explicit old-signature identity, borrowed verification key and required coverage. */
    public val preservedSignature: XmlPreservedSignatureRequirement,
    /** Independent receipt-allocation and inspection-work limits for preservation verification. */
    public val preservationReceiptLimits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
)
