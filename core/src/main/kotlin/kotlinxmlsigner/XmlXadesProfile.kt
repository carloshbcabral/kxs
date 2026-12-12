package kotlinxmlsigner

/** The profile explicitly selected by the caller. */
public enum class XmlXadesProfile {
    /** Classic BES with the SigningCertificate property. */
    CLASSIC_BES,

    /** Baseline B-B with the SigningCertificateV2 property. */
    BASELINE_B_B,
}

/** Outcome of the selected profile check on authenticated XML. */
public enum class XmlXadesProfileStatus {
    /** The supported profile rules matched the checked signature. */
    CONFORMS,
    /** At least one required rule failed. */
    REJECTED,
    /** The signature uses a form outside this operation's supported set. */
    UNSUPPORTED,
    /** No profile verdict was reached. */
    NOT_ASSESSED,
}
