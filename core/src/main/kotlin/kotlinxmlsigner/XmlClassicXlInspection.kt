package kotlinxmlsigner

import kotlinxmlsigner.internal.signature.TimestampValidationDataMaterial

/** Classic X observations and unsigned validation values from the same selected signature. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicXlInspection
internal constructor(
    /** The signed prerequisites and the separate direct T, C references and X observations. */
    public val classicX: XmlClassicXInspection,
    /** The independent observation of directly embedded certificate and revocation values. */
    public val validationValues: XmlClassicXlValues,
)

/**
 * Bounded observation of direct Classic X-L values. Captured candidates need independent
 * authentication and reference binding before they can support a historical validation result.
 */
@Suppress("LibraryEntitiesShouldNotBePublic")
public sealed interface XmlClassicXlValues {
    /** Signed admission or required payload coverage prevented unsigned capture. */
    public data object NotExamined : XmlClassicXlValues

    /** Neither direct validation-values property appeared under the selected signature. */
    public data object Absent : XmlClassicXlValues

    /**
     * Direct Base64-decoded candidates in source order within their categories. A category can be
     * empty. Minimum evidence requirements belong to the later assessment.
     */
    public class Captured internal constructor(material: TimestampValidationDataMaterial) :
        XmlClassicXlValues {
        /**
         * Copies of candidate certificates, CRLs and OCSP responses remain detached from capture.
         */
        public val candidates: XmlSignatureValidationData = XmlSignatureValidationData(material)
    }

    /** No candidate collection is issued when a selected validation-values property fails. */
    @Suppress("UseDataClass")
    public class Rejected
    internal constructor(
        /** The kind of failure in the values collection. */
        public val reason: XmlClassicXlValueRejection,
        /** The specific diagnostic from structure, representation or resource checks. */
        public val reasonCode: String,
    ) : XmlClassicXlValues
}

/** Failure categories specific to the direct embedded-values observation. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public enum class XmlClassicXlValueRejection {
    /** The property grammar or lexical value could not be admitted. */
    MALFORMED,
    /** The value used a representation outside the supported contract. */
    UNSUPPORTED,
    /** Selection work or evidence size exceeded an applicable limit. */
    LIMIT,
}
