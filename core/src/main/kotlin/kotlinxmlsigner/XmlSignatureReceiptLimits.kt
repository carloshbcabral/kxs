package kotlinxmlsigner

/** Independent, nonnegative receipt-allocation and inspection-work budgets per operation. */
public class XmlSignatureReceiptLimits(
    /**
     * Maximum application-declared namespace bindings, rechecked independently of DTO copy caps.
     */
    public val maxRequiredNamespaceBindings: Int = 128,
    /** Maximum retained emitted events, context seeds and provenance entries. */
    public val maxReceiptEvents: Int = 100_000,
    /** Maximum retained canonical receipt text UTF-16 units, including context/provenance text. */
    public val maxReceiptTextCharacters: Int = 1_048_576,
    /** Maximum receipt construction or individual bounded inspection-query work visits. */
    public val maxReceiptWork: Int = 4_000_000,
) {
    init {
        require(maxRequiredNamespaceBindings >= 0) {
            "maxRequiredNamespaceBindings must be non-negative."
        }
        require(maxReceiptEvents >= 0) { "maxReceiptEvents must be non-negative." }
        require(maxReceiptTextCharacters >= 0) {
            "maxReceiptTextCharacters must be non-negative."
        }
        require(maxReceiptWork >= 0) { "maxReceiptWork must be non-negative." }
    }
}
