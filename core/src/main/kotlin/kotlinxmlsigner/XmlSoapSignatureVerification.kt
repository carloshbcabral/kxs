package kotlinxmlsigner

import java.util.Collections

/** Outcome of checking one WS-Security SOAP message and admitting its covered parts. */
public class XmlSoapSignatureVerification
internal constructor(
    /** XMLDSig and required SOAP coverage outcome. Its protected payload is the Body. */
    public val verification: XmlSignatureVerification,
    /** Exact protected Timestamp when present and admitted together with the Body. */
    public val timestamp: XmlProtectedPayload?,
    headers: Map<XmlExpandedName, XmlProtectedPayload> = emptyMap(),
) {
    /** Exact protected header blocks keyed by their required expanded names. */
    public val headers: Map<XmlExpandedName, XmlProtectedPayload> =
        Collections.unmodifiableMap(LinkedHashMap(headers))

    /** Exact protected Body after every required part passed signature and coverage checks. */
    public val body: XmlProtectedPayload?
        get() = (verification as? XmlSignatureChecked)?.payload

    init {
        require(body != null || timestamp == null && headers.isEmpty()) {
            "Protected SOAP headers and Timestamp require a protected Body."
        }
    }
}
