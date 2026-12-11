package kotlinxmlsigner

/** Creation of a SOAP 1.1 or 1.2 Body signature with its optional Timestamp reference. */
public sealed interface XmlSoapSignatureCreation {
    /** The selected Header contains the generated Signature, with all references verified. */
    public class Created
    internal constructor(
        /** Complete signed XML after serialized output self-verification. */
        public val xml: String,
    ) : XmlSoapSignatureCreation

    /** Creation stopped before it could return signed XML. */
    public class Rejected
    internal constructor(
        /** Closed failure domain and reason. */
        public val failure: XmlSignatureFailure,
    ) : XmlSoapSignatureCreation
}
