package kotlinxmlsigner.evidence.certificate

/** Reasons for rejecting an OCSP request input before producing bytes. */
public enum class OcspRequestRejection {
    /** A certificate exceeds the byte budget. */
    INPUT_LIMIT,

    /** A certificate exceeds the bounded native structure budget. */
    STRUCTURE_LIMIT,

    /** A certificate or required CertID field is invalid for the encoded request. */
    INVALID_CERTIFICATE,
}

/** A rejected OCSP input, with a stable reason and message. */
public class OcspRequestException
internal constructor(
    /** The reason no request was produced. */
    public val reason: OcspRequestRejection,
) : IllegalArgumentException("OCSP request rejected: ${reason.name}.")
