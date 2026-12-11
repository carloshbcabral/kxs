package kotlinxmlsigner

/**
 * Two independently verified sibling signatures with exact final source locations.
 *
 * Every reference in each signature verified. The old signature also matched its explicit
 * preservation requirement before and after append. This result issues no union payload, quorum,
 * signer trust or certificate-profile assertion.
 */
public class XmlAppendedSameDocumentSignature
internal constructor(
    /** Final serialized document whose two signatures were independently verified. */
    public val xml: String,
    /** Immutable options for the new signature; no borrowed preservation key is retained here. */
    public val options: XmlSameDocumentSignatureOptions,
    /** Exact final-source location of the preserved signature, without a trust assertion. */
    public val preservedSignatureLocation: XmlElementLocation,
    /** Exact final-source location of the newly appended sibling signature. */
    public val newSignatureLocation: XmlElementLocation,
) : XmlSignatureCreation
