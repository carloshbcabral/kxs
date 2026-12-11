package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Machine-readable rejection of a NF3e fiscal operation. */
public enum class Nf3eFiscalRejection {
    /** The document variant or access-key fields differ from the requested operation. */
    INVALID_IDENTITY,
    /** XML parsing or an input limit rejected the document. */
    XML,
    /** The signature or its wire layout does not match the fixed profile. */
    SIGNATURE_LAYOUT,
    /** The reference does not resolve to the expected information element. */
    REFERENCES,
    /** The DER certificate size or format is unsupported. */
    CERTIFICATE,
    /** The embedded certificate differs from the caller's certificate. */
    CERTIFICATE_MISMATCH,
    /** The key pair, key size or signature width is incompatible. */
    KEY,
    /** The operation cannot return XML within its byte budget. */
    OUTPUT_LIMIT,
    /** The underlying platform cryptographic operation failed. */
    PROVIDER,
    /** The signature or digest did not verify. */
    INTEGRITY,
}

/** A NF3e rejection with no caller input or provider diagnostic in its message. */
public class Nf3eFiscalException
internal constructor(
    /** Purpose-specific rejection category for the operation. */
    public val reason: Nf3eFiscalRejection,
    /** Underlying typed XML rejection when available. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("NF3e XML operation rejected: ${reason.name}.")

internal fun <T> nf3eFailureBoundary(operation: () -> T): T =
    try {
        fiscalFailureBoundary(operation)
    } catch (failure: NfeFiscalException) {
        throw failure.asNf3eFailure()
    }

private fun NfeFiscalException.asNf3eFailure(): Nf3eFiscalException {
    val nf3eReason =
        when (reason) {
            NfeFiscalRejection.INVALID_IDENTITY -> Nf3eFiscalRejection.INVALID_IDENTITY
            NfeFiscalRejection.XML -> Nf3eFiscalRejection.XML
            NfeFiscalRejection.SIGNATURE_LAYOUT -> Nf3eFiscalRejection.SIGNATURE_LAYOUT
            NfeFiscalRejection.REFERENCES -> Nf3eFiscalRejection.REFERENCES
            NfeFiscalRejection.CERTIFICATE -> Nf3eFiscalRejection.CERTIFICATE
            NfeFiscalRejection.CERTIFICATE_MISMATCH -> Nf3eFiscalRejection.CERTIFICATE_MISMATCH
            NfeFiscalRejection.KEY -> Nf3eFiscalRejection.KEY
            NfeFiscalRejection.OUTPUT_LIMIT -> Nf3eFiscalRejection.OUTPUT_LIMIT
            NfeFiscalRejection.PROVIDER -> Nf3eFiscalRejection.PROVIDER
            NfeFiscalRejection.INTEGRITY -> Nf3eFiscalRejection.INTEGRITY
        }
    return Nf3eFiscalException(nf3eReason, xmlReason)
}
