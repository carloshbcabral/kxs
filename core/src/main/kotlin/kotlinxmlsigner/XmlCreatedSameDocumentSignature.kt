package kotlinxmlsigner

/** Completed same-document creation after every serialized direct Reference has verified. */
public class XmlCreatedSameDocumentSignature
internal constructor(
    /** Final XML, containing no private material or implicit signer-trust assessment. */
    public val xml: String,
    /** Owned immutable target order and explicit signature algorithm actually used. */
    public val options: XmlSameDocumentSignatureOptions,
) : XmlSignatureCreation
