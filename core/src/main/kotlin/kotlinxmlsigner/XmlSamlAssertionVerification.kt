package kotlinxmlsigner

/** Verification and admission of one directly signed SAML 2.0 Assertion. */
public class XmlSamlAssertionVerification
internal constructor(
    /**
     * Signature, integrity and required-payload outcome. Only its admitted payload is
     * authenticated.
     */
    public val verification: XmlSignatureVerification,
    /** Index in the configured trust list, present only when the Assertion payload was admitted. */
    public val trustedKeyIndex: Int?,
) {
    /** Exact admitted Assertion payload, available only after integrity and coverage pass. */
    public val payload: XmlProtectedPayload?
        get() = (verification as? XmlSignatureChecked)?.payload

    init {
        require((trustedKeyIndex != null) == (payload != null)) {
            "A configured key index requires an admitted Assertion payload."
        }
    }
}
