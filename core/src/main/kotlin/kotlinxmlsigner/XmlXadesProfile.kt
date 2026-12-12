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

/** Binding between the supplied DER, the XML signature key and the signed certificate property. */
public enum class XmlXadesCertificateBinding {
    /** The signed certificate property and signature key matched the supplied certificate. */
    MATCH,

    /** A required certificate or signature-key binding disagreed with the supplied certificate. */
    MISMATCH,

    /** Verification did not reach a certificate-binding verdict. */
    NOT_ASSESSED,
}

/** Result of one explicitly selected XAdES profile check. */
// Library-issued assessments retain their closed ABI without generated copy/component methods.
@Suppress("UseDataClass")
public class XmlXadesProfileAssessment
internal constructor(
    /** The profile selected by the caller. */
    public val selected: XmlXadesProfile,
    /** The outcome of the selected profile check. */
    public val status: XmlXadesProfileStatus,
    /** Optional library reason code for a rejected, unsupported or unassessed profile. */
    public val reasonCode: String? = null,
    /** The digest-verified SignedProperties reference after ownership and coverage matched. */
    public val signedPropertiesReferenceIndex: Int? = null,
)

/** Result of comparing authenticated policy metadata and digest with the allowed local policy. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public enum class XmlClassicEpesPolicyStatus {
    /** The identifier, SPURI and SHA-256 digest matched. */
    MATCH,
    /** An explicit policy requirement failed. */
    REJECTED,
    /** The policy uses a form outside this operation's supported set. */
    UNSUPPORTED,
    /** Verification did not reach a policy verdict. */
    NOT_ASSESSED,
}
