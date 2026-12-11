package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Machine-readable rejection of a MDF-e fiscal operation. */
public enum class MdfeFiscalRejection {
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

/** An MDF-e rejection with no caller input or provider diagnostic in its message. */
public class MdfeFiscalException
internal constructor(
    /** Purpose-specific rejection category for the operation. */
    public val reason: MdfeFiscalRejection,
    /** Underlying typed XML rejection when available. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("MDF-e XML operation rejected: ${reason.name}.")

internal fun <T> mdfeFailureBoundary(operation: () -> T): T =
    try {
        fiscalFailureBoundary(operation)
    } catch (failure: NfeFiscalException) {
        throw failure.asMdfeFailure()
    }

private fun NfeFiscalException.asMdfeFailure(): MdfeFiscalException {
    val mdfeReason =
        when (reason) {
            NfeFiscalRejection.INVALID_IDENTITY -> MdfeFiscalRejection.INVALID_IDENTITY
            NfeFiscalRejection.XML -> MdfeFiscalRejection.XML
            NfeFiscalRejection.SIGNATURE_LAYOUT -> MdfeFiscalRejection.SIGNATURE_LAYOUT
            NfeFiscalRejection.REFERENCES -> MdfeFiscalRejection.REFERENCES
            NfeFiscalRejection.CERTIFICATE -> MdfeFiscalRejection.CERTIFICATE
            NfeFiscalRejection.CERTIFICATE_MISMATCH -> MdfeFiscalRejection.CERTIFICATE_MISMATCH
            NfeFiscalRejection.KEY -> MdfeFiscalRejection.KEY
            NfeFiscalRejection.OUTPUT_LIMIT -> MdfeFiscalRejection.OUTPUT_LIMIT
            NfeFiscalRejection.PROVIDER -> MdfeFiscalRejection.PROVIDER
            NfeFiscalRejection.INTEGRITY -> MdfeFiscalRejection.INTEGRITY
        }
    return MdfeFiscalException(mdfeReason, xmlReason)
}
