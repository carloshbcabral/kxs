package kotlinxmlsigner

/** Seven independent, nonnegative same-document reference and selection budgets per operation. */
public class XmlSignatureReferenceLimits(
    /** Maximum strict UTF-8 bytes in one reference URI. */
    public val maxUriUtf8Bytes: Int = 16_384,
    /** Maximum strict UTF-8 bytes in one ID value or bounded registry name component. */
    public val maxIdValueUtf8Bytes: Int = 4_096,
    /** Maximum full-document ID claims, including claims outside the selected payload. */
    public val maxIdClaims: Int = 100_000,
    /** Maximum retained source selection atoms and pruning entries. */
    public val maxSelectionAtoms: Int = 100_000,
    /** Maximum operation-wide source selection and membership work visits. */
    public val maxSelectionVisits: Int = 4_000_000,
    /** Maximum operation-wide namespace context work visits. */
    public val maxNamespaceVisits: Int = 1_000_000,
    /** Maximum ID registration entries admitted by the verification operation. */
    public val maxRegistryEntries: Int = 128,
) {
    init {
        require(maxUriUtf8Bytes >= 0) { "maxUriUtf8Bytes must be non-negative." }
        require(maxIdValueUtf8Bytes >= 0) { "maxIdValueUtf8Bytes must be non-negative." }
        require(maxIdClaims >= 0) { "maxIdClaims must be non-negative." }
        require(maxSelectionAtoms >= 0) { "maxSelectionAtoms must be non-negative." }
        require(maxSelectionVisits >= 0) { "maxSelectionVisits must be non-negative." }
        require(maxNamespaceVisits >= 0) { "maxNamespaceVisits must be non-negative." }
        require(maxRegistryEntries >= 0) { "maxRegistryEntries must be non-negative." }
    }
}
