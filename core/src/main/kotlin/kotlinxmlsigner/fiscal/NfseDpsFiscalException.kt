package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlRejection

/** Machine-readable rejection of a National DPS fiscal operation. */
public enum class NfseDpsFiscalRejection {
    /** The document variant or DPS identifier fields differ from the requested operation. */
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

/** A National DPS rejection with no caller input or provider diagnostic in its message. */
public class NfseDpsFiscalException
internal constructor(
    /** Purpose-specific rejection category for the operation. */
    public val reason: NfseDpsFiscalRejection,
    /** Underlying typed XML rejection when available. */
    public val xmlReason: XmlRejection? = null,
) : IllegalArgumentException("National DPS XML operation rejected: ${reason.name}.")

internal fun <T> nfseDpsFailureBoundary(operation: () -> T): T =
    try {
        fiscalFailureBoundary(operation)
    } catch (failure: NfeFiscalException) {
        throw failure.asNfseDpsFailure()
    }

private fun NfeFiscalException.asNfseDpsFailure(): NfseDpsFiscalException {
    val nfseDpsReason =
        when (reason) {
            NfeFiscalRejection.INVALID_IDENTITY -> NfseDpsFiscalRejection.INVALID_IDENTITY
            NfeFiscalRejection.XML -> NfseDpsFiscalRejection.XML
            NfeFiscalRejection.SIGNATURE_LAYOUT -> NfseDpsFiscalRejection.SIGNATURE_LAYOUT
            NfeFiscalRejection.REFERENCES -> NfseDpsFiscalRejection.REFERENCES
            NfeFiscalRejection.CERTIFICATE -> NfseDpsFiscalRejection.CERTIFICATE
            NfeFiscalRejection.CERTIFICATE_MISMATCH -> NfseDpsFiscalRejection.CERTIFICATE_MISMATCH
            NfeFiscalRejection.KEY -> NfseDpsFiscalRejection.KEY
            NfeFiscalRejection.OUTPUT_LIMIT -> NfseDpsFiscalRejection.OUTPUT_LIMIT
            NfeFiscalRejection.PROVIDER -> NfseDpsFiscalRejection.PROVIDER
            NfeFiscalRejection.INTEGRITY -> NfseDpsFiscalRejection.INTEGRITY
        }
    return NfseDpsFiscalException(nfseDpsReason, xmlReason)
}
