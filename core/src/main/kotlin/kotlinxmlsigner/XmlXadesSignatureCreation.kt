package kotlinxmlsigner

/** Creation result for the two directly incorporated XAdES profile forms. */
public sealed interface XmlXadesSignatureCreation {
    /**
     * Serialized XML after signature integrity, both References and their target bindings pass.
     * Certificate trust, revocation and trusted time require separate assessment.
     */
    public class Created
    internal constructor(
        /** Complete signed XML for the operation's emitted profile. */
        public val xml: String,
        private val payloadBytes: ByteArray,
        private val signedPropertiesBytes: ByteArray,
        private val signedInfoBytes: ByteArray,
    ) : XmlXadesSignatureCreation {
        /** A fresh copy of the verified data Reference octets. */
        public fun payloadCanonicalBytes(): ByteArray = payloadBytes.copyOf()

        /** A fresh copy of the verified SignedProperties Reference octets. */
        public fun signedPropertiesCanonicalBytes(): ByteArray = signedPropertiesBytes.copyOf()

        /** A fresh copy of the canonical SignedInfo octets from the same verified document. */
        public fun signedInfoCanonicalBytes(): ByteArray = signedInfoBytes.copyOf()
    }

    /** Typed failure before any signed output is returned. */
    // A public data class would expose copy/component methods on this library-issued result.
    @Suppress("UseDataClass")
    public class Rejected
    internal constructor(
        /** Closed XML, signature or reference rejection. */
        public val failure: XmlSignatureFailure,
    ) : XmlXadesSignatureCreation
}
