package kotlinxmlsigner

/**
 * Safe bounded-inspection failure. No partial result, XML, key data or native cause is attached.
 * Coroutine cancellation propagates unchanged and is never converted into this exception.
 */
public class XmlPayloadReadException
internal constructor(
    /** Closed canonical-receipt category that prevented this inspection query. */
    public val reason: XmlSignatureReceiptRejection,
) : IllegalStateException("Protected XML inspection rejected: ${reason.name}.")
