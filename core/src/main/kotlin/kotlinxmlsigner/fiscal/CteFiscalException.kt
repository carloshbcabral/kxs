package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Machine-readable rejection of a CT-e fiscal operation. */
public enum class CteFiscalRejection {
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

/** A CT-e rejection with no caller input or provider diagnostic in its message. */
public class CteFiscalException
internal constructor(
    /** Purpose-specific rejection category for the operation. */
    public val reason: CteFiscalRejection,
    /** Underlying typed XML rejection when available. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("CT-e XML operation rejected: ${reason.name}.")

internal fun <T> cteFailureBoundary(operation: () -> T): T =
    try {
        fiscalFailureBoundary(operation)
    } catch (failure: NfeFiscalException) {
        throw failure.asCteFailure()
    }

private fun NfeFiscalException.asCteFailure(): CteFiscalException {
    val cteReason =
        when (reason) {
            NfeFiscalRejection.INVALID_IDENTITY -> CteFiscalRejection.INVALID_IDENTITY
            NfeFiscalRejection.XML -> CteFiscalRejection.XML
            NfeFiscalRejection.SIGNATURE_LAYOUT -> CteFiscalRejection.SIGNATURE_LAYOUT
            NfeFiscalRejection.REFERENCES -> CteFiscalRejection.REFERENCES
            NfeFiscalRejection.CERTIFICATE -> CteFiscalRejection.CERTIFICATE
            NfeFiscalRejection.CERTIFICATE_MISMATCH -> CteFiscalRejection.CERTIFICATE_MISMATCH
            NfeFiscalRejection.KEY -> CteFiscalRejection.KEY
            NfeFiscalRejection.OUTPUT_LIMIT -> CteFiscalRejection.OUTPUT_LIMIT
            NfeFiscalRejection.PROVIDER -> CteFiscalRejection.PROVIDER
            NfeFiscalRejection.INTEGRITY -> CteFiscalRejection.INTEGRITY
        }
    return CteFiscalException(cteReason, xmlReason)
}
