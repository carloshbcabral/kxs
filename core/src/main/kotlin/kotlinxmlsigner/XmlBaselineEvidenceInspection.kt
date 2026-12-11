package kotlinxmlsigner

/**
 * Results from the requested Baseline signed prerequisites and one direct signature timestamp.
 * Evidence evaluation remains a separate caller operation. Values and timestamp observations belong
 * to the selected signature and its authenticated ordinary data reference.
 */
// A generated data-class copy would allow a caller to assemble a result from different captures.
// Review this exception if issuance or ownership changes.
@Suppress("UseDataClass")
public class XmlBaselineEvidenceInspection
internal constructor(
    /** Signed Baseline prerequisites and coverage of the exact requested payload. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
    /** Bound signer DER, canonical signed value and token when captured, or the disposition. */
    public val directTimestamp: XmlXadesDirectTimestamp,
    /** Candidates directly under this signature's unsigned signature properties, if present. */
    public val directValidationData: XmlSignatureValidationData?,
    /**
     * Owned XML projection after matching the signed prerequisites, coverage and timestamp form.
     * Its availability conveys no verdict on the timestamp, paths, certificate status or LT level.
     */
    public val signedPayload: XmlProtectedPayload?,
)
