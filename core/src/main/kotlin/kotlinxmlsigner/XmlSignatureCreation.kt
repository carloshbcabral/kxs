package kotlinxmlsigner

/** Signature creation either completes its final self-verification or yields no XML. */
public sealed interface XmlSignatureCreation

/** A completed integrity operation; signer trust, paths, revocation and time are not assessed. */
public class XmlCreatedSignature
internal constructor(
    /** Complete serialized XML, returned only after every generated Reference verifies. */
    public val xml: String,
    /** Immutable methods and URI form actually used for this generated signature. */
    public val options: XmlEnvelopedSignatureOptions,
) : XmlSignatureCreation

/** Completed enveloping creation after serialized SignatureValue and Reference verification. */
public class XmlCreatedEnvelopingSignature
internal constructor(
    /** Complete returned XML; contains no private-key material or implicit trust assessment. */
    public val xml: String,
    /** Immutable configuration actually used for this result. */
    public val options: XmlEnvelopingSignatureOptions,
) : XmlSignatureCreation {
    /** Exact caller-selected ID of the generated Object, derived from its immutable options. */
    public val objectId: String
        get() = options.objectId
}

/** Safe typed rejection; no partial XML, key material, native message or cause is retained. */
public class XmlSignatureCreationRejected
internal constructor(
    /** Exact existing XML, reference or signature failure domain and category. */
    public val failure: XmlSignatureFailure,
) : XmlSignatureCreation

/** A standalone SAML Assertion signature or a typed failure with no partial output. */
public sealed interface XmlSamlAssertionSignatureCreation {
    /** The serialized Assertion with the emitted signature and Reference verified. */
    public class Created
    internal constructor(
        /** The complete signed Assertion XML. */
        public val xml: String,
    ) : XmlSamlAssertionSignatureCreation

    /** A closed XML, reference, or signature failure. */
    public class Rejected
    internal constructor(
        /** The typed failure returned by the bounded signature operations. */
        public val failure: XmlSignatureFailure,
    ) : XmlSamlAssertionSignatureCreation
}

/** A standalone SAML Response signature or a typed failure with no partial output. */
public sealed interface XmlSamlResponseSignatureCreation {
    /** The serialized Response with the emitted signature and Reference verified. */
    public class Created
    internal constructor(
        /** The complete signed Response XML. */
        public val xml: String,
    ) : XmlSamlResponseSignatureCreation

    /** A closed XML, reference, or signature failure. */
    public class Rejected
    internal constructor(
        /** The typed failure returned by the bounded signature operations. */
        public val failure: XmlSignatureFailure,
    ) : XmlSamlResponseSignatureCreation
}

/** Creation of a direct SAML metadata signature, with typed failure and no partial XML. */
public sealed interface XmlSamlMetadataSignatureCreation {
    /** The complete descriptor after serialized signature self-verification. */
    public class Created
    internal constructor(
        /** Complete signed metadata document. */
        public val xml: String,
    ) : XmlSamlMetadataSignatureCreation

    /** Creation stopped before returning a signed descriptor. */
    public class Rejected
    internal constructor(
        /** Closed failure domain and reason. */
        public val failure: XmlSignatureFailure,
    ) : XmlSamlMetadataSignatureCreation
}
