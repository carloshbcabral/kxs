package kotlinxmlsigner

/** Required comment treatment for payload admission; it does not alter a signed transform. */
public enum class XmlPayloadComments {
    /** Do not require or expose comments in the admitted application projection. */
    EXCLUDE,
    /** Require URI eligibility and actual WithComments output for all required payload comments. */
    REQUIRE,
}
