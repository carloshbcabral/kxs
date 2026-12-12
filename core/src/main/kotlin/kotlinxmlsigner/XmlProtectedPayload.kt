package kotlinxmlsigner

/**
 * Admitted complete payload. Only the library factory may issue it after all verification, digest,
 * exact location, comment, namespace and owning-Signature coverage gates have passed.
 */
public class XmlProtectedPayload
internal constructor(
    /** Root of the admitted canonical projection from the same snapshot and chosen Reference. */
    public val root: XmlPayloadElement,
    /** One direct Reference index; no union of partial or differently canonicalized witnesses. */
    public val referenceIndex: Int,
    /** Actual Reference canonicalization method, distinct from SignedInfo's method. */
    public val canonicalization: XmlSignatureCanonicalization,
) {
    init {
        require(referenceIndex >= 0) { "Payload witness index must be non-negative." }
    }
}
