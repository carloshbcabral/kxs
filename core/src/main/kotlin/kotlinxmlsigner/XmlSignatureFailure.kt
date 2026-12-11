package kotlinxmlsigner

/** Closed failure domains, independent of provider/runtime exception names and messages. */
public enum class XmlSignatureFailureDomain {
    /** XML parsing, normalization or XML-operation limits. */
    XML,
    /** Signature structure, algorithms, values, key policy or provider operation. */
    SIGNATURE,
    /** Same-document reference, ID, source identity or selection. */
    REFERENCE,
    /** Actual canonical output receipt or bounded inspection. */
    RECEIPT,
    /** Required application payload coverage. */
    COVERAGE,
}

/** A safe typed failure containing no source data, key, native cause or arbitrary diagnostic. */
public sealed interface XmlSignatureFailure {
    /** The closed domain of this failure; each subtype retains its corresponding reason enum. */
    public val domain: XmlSignatureFailureDomain

    /** Existing public XML reasons are retained without a second XML reason vocabulary. */
    public class Xml
    internal constructor(
        /** Closed XML rejection category. */
        public val reason: XmlRejection,
    ) : XmlSignatureFailure {
        public override val domain: XmlSignatureFailureDomain = XmlSignatureFailureDomain.XML
    }

    /** A signature-engine rejection, mapped exhaustively by the library. */
    public class Signature
    internal constructor(
        /** Closed signature rejection category. */
        public val reason: XmlSignatureRejection,
    ) : XmlSignatureFailure {
        public override val domain: XmlSignatureFailureDomain = XmlSignatureFailureDomain.SIGNATURE
    }

    /** A reference/selection rejection, mapped exhaustively by the library. */
    public class Reference
    internal constructor(
        /** Closed reference rejection category. */
        public val reason: XmlSignatureReferenceRejection,
    ) : XmlSignatureFailure {
        public override val domain: XmlSignatureFailureDomain = XmlSignatureFailureDomain.REFERENCE
    }

    /** A canonical output receipt or inspection rejection. */
    public class Receipt
    internal constructor(
        /** Closed receipt rejection category. */
        public val reason: XmlSignatureReceiptRejection,
    ) : XmlSignatureFailure {
        public override val domain: XmlSignatureFailureDomain = XmlSignatureFailureDomain.RECEIPT
    }

    /** A required-payload coverage rejection, separate from cryptographic integrity. */
    public class Coverage
    internal constructor(
        /** Closed coverage rejection category. */
        public val reason: XmlPayloadCoverageRejection,
    ) : XmlSignatureFailure {
        public override val domain: XmlSignatureFailureDomain = XmlSignatureFailureDomain.COVERAGE
    }
}
