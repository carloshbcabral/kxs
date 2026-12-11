package kotlinxmlsigner

/**
 * Application-required namespace meaning, checked against source and actual canonical output.
 *
 * This descriptor supplies no namespace resolver and confers no protection by itself. Verification
 * validates names and requires the expected binding in both the source and actual Reference output
 * context. Exclusive canonicalization may commit it by visible use or its Reference PrefixList; a
 * SignedInfo-only PrefixList or snapshot membership alone is insufficient.
 */
public class XmlRequiredNamespaceBinding(
    /** Exact same-snapshot element location where the binding must hold within the payload. */
    public val at: XmlElementLocation,
    /** Literal namespace prefix; the empty string denotes the default namespace. */
    public val prefix: String,
    /** Exact required namespace URI; no URI normalization or resource lookup is performed. */
    public val expectedNamespaceUri: String,
)
