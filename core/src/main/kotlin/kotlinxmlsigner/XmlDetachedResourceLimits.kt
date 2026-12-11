package kotlinxmlsigner

/** Independent per-call external storage, raw digest-work and explicit resolver-call limits. */
public class XmlDetachedResourceLimits(
    /** Maximum owned resource bytes, independently of XML and canonical-output budgets. */
    public val maxResourceBytes: Int = 4_194_304,
    /** Aggregate raw bytes digested: creation needs two passes; verification needs one. */
    public val maxDigestBytes: Long = 8_388_608L,
    /**
     * Maximum explicit callback invocations; direct-content creation does not consume this budget.
     */
    public val maxResolverCalls: Int = 1,
) {
    init {
        require(maxResourceBytes >= 0) { "maxResourceBytes must be non-negative." }
        require(maxDigestBytes >= 0) { "maxDigestBytes must be non-negative." }
        require(maxResolverCalls >= 0) { "maxResolverCalls must be non-negative." }
    }
}
