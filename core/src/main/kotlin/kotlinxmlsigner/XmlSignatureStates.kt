package kotlinxmlsigner

/** Result of a cryptographic check; absent execution is distinct from a negative result. */
public enum class XmlSignatureCheckState {
    /** The check executed and matched. */
    VALID,
    /** The check executed and did not match. */
    INVALID,
    /** The check did not complete; consult its typed failure when present. */
    NOT_EVALUATED,
}

/** Whether one required payload has the specified complete authenticated witness. */
public enum class XmlPayloadCoverageState {
    /** All required coverage predicates matched the same snapshot and Reference receipt. */
    MATCH,
    /** Coverage ran and at least one required predicate failed. */
    MISMATCH,
    /** Coverage was not evaluated; no payload admission follows from this state. */
    NOT_EVALUATED,
}

/** This first verifier evaluates integrity and coverage, not signer trust or external validity. */
public enum class XmlSignatureAssessmentState {
    /** No assessment was performed; this is neither a positive nor a negative trust result. */
    NOT_ASSESSED,
}

/** Explicit unassessed security domains; construction cannot turn integrity into trust. */
public class XmlSignatureAssessments internal constructor() {
    /** Signer identity and trust were not assessed. */
    public val signerTrust: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED
    /** Certificate path validity was not assessed. */
    public val certificatePath: XmlSignatureAssessmentState =
        XmlSignatureAssessmentState.NOT_ASSESSED
    /** Certificate revocation was not assessed. */
    public val revocation: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED
    /** Trusted time and timestamp validity were not assessed. */
    public val time: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED
    /** An application or industry signature profile was not assessed. */
    public val profile: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED
}
