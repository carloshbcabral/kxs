package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlSignatureFailure

/** Machine-readable rejection of an offline EFD-Reinf R-1000 operation. */
public enum class EfdReinfR1000Rejection {
    /** The event or its identity differs from the requested contributor inclusion. */
    INVALID_EVENT,
    /** The XML syntax or parser limits rejected the event. */
    XML,
    /**
     * Signature placement, namespace, algorithms or reference differ from the required wire form.
     */
    SIGNATURE_LAYOUT,
    /** The caller's certificate is malformed or outside the capture budget. */
    CERTIFICATE,
    /** The embedded DER differs from the exact caller pin. */
    CERTIFICATE_MISMATCH,
    /** The caller's keys and leaf certificate are incompatible. */
    KEY,
    /** The complete signed XML exceeds the output budget. */
    OUTPUT_LIMIT,
    /** The shared signature engine rejected cryptographic work or a resource limit. */
    SIGNATURE,
    /** The signature or the required whole-event coverage did not verify. */
    INTEGRITY,
}

/** A closed failure with no event data, certificate bytes or native diagnostic. */
public class EfdReinfR1000Exception
internal constructor(
    /** The profile-level reason. */
    public val reason: EfdReinfR1000Rejection,
    /** Safe detail from the shared XML or signature engine when available. */
    public val failure: XmlSignatureFailure? = null,
) : IllegalArgumentException("EFD-Reinf R-1000 operation rejected: ${reason.name}.")
