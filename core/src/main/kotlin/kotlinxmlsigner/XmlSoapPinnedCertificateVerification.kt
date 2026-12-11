package kotlinxmlsigner

/** Verification of a SOAP message under an explicitly authorized X.509 certificate. */
public class XmlSoapPinnedCertificateVerification
internal constructor(
    /** Signature outcome and the protected SOAP parts, if all required parts were admitted. */
    public val soap: XmlSoapSignatureVerification,
    /** Exact signed token projection, available only together with the protected SOAP parts. */
    public val token: XmlProtectedPayload?,
) {
    init {
        require((soap.body == null) == (token == null)) {
            "The pinned certificate result must admit the Body and token together."
        }
    }
}
