package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Safe machine-readable reason for a rejected fiscal operation. */
public enum class NfeFiscalRejection {
    /** The document does not match the expected operation or identity. */
    INVALID_IDENTITY,
    /** The XML parser or XML limits rejected the document. */
    XML,
    /** The wire namespace, signature placement, algorithms or signature structure differ. */
    SIGNATURE_LAYOUT,
    /** An XML reference did not resolve to its expected subtree. */
    REFERENCES,
    /** The supplied certificate has an unsupported size or format. */
    CERTIFICATE,
    /** The embedded certificate differs from the supplied certificate. */
    CERTIFICATE_MISMATCH,
    /** The supplied key pair or signature width is incompatible with the fiscal profile. */
    KEY,
    /** The output would exceed its byte budget. */
    OUTPUT_LIMIT,
    /** The platform cryptographic operation was unavailable or failed. */
    PROVIDER,
    /** The signature or digest did not verify. */
    INTEGRITY,
}

/** Rejection with a closed reason and no supplied XML, certificate, key or provider diagnostic. */
public class NfeFiscalException
internal constructor(
    /** The operation's primary rejection reason. */
    public val reason: NfeFiscalRejection,
    /** The underlying safe XML reason when the rejection arose from XML processing. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("Fiscal XML operation rejected: ${reason.name}.")
