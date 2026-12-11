package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Machine-readable rejection of an NFCom fiscal operation. */
public enum class NfcomFiscalRejection {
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

/** An NFCom rejection with no caller input or provider diagnostic in its message. */
public class NfcomFiscalException
internal constructor(
    /** Purpose-specific rejection category for the operation. */
    public val reason: NfcomFiscalRejection,
    /** Underlying typed XML rejection when available. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("NFCom XML operation rejected: ${reason.name}.")

internal fun <T> nfcomFailureBoundary(operation: () -> T): T =
    try {
        fiscalFailureBoundary(operation)
    } catch (failure: NfeFiscalException) {
        throw failure.asNfcomFailure()
    }

private fun NfeFiscalException.asNfcomFailure(): NfcomFiscalException {
    val nfcomReason =
        when (reason) {
            NfeFiscalRejection.INVALID_IDENTITY -> NfcomFiscalRejection.INVALID_IDENTITY
            NfeFiscalRejection.XML -> NfcomFiscalRejection.XML
            NfeFiscalRejection.SIGNATURE_LAYOUT -> NfcomFiscalRejection.SIGNATURE_LAYOUT
            NfeFiscalRejection.REFERENCES -> NfcomFiscalRejection.REFERENCES
            NfeFiscalRejection.CERTIFICATE -> NfcomFiscalRejection.CERTIFICATE
            NfeFiscalRejection.CERTIFICATE_MISMATCH -> NfcomFiscalRejection.CERTIFICATE_MISMATCH
            NfeFiscalRejection.KEY -> NfcomFiscalRejection.KEY
            NfeFiscalRejection.OUTPUT_LIMIT -> NfcomFiscalRejection.OUTPUT_LIMIT
            NfeFiscalRejection.PROVIDER -> NfcomFiscalRejection.PROVIDER
            NfeFiscalRejection.INTEGRITY -> NfcomFiscalRejection.INTEGRITY
        }
    return NfcomFiscalException(nfcomReason, xmlReason)
}
