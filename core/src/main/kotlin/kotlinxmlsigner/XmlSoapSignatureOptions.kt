package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/** Controls the recipient, required SOAP parts, and signature method for SOAP creation. */
public class XmlSoapSignatureOptions
private constructor(
    /** The selected SOAP actor or role. An omitted value selects the final receiver. */
    public val expectedTarget: String?,
    /** Require a direct Timestamp. Any admitted Timestamp is signed regardless of this option. */
    public val isTimestampRequired: Boolean,
    /** Explicit signature method. References always use SHA-256. */
    public val signatureAlgorithm: XmlSignatureAlgorithm,
    headerNames: List<XmlExpandedName>,
) {
    /** Exact expanded names of required direct application headers for the selected recipient. */
    public val requiredHeaders: List<XmlExpandedName> = headerNames

    /** Requires only the Body and the direct Timestamp when present. */
    @JvmOverloads
    public constructor(
        expectedTarget: String? = null,
        isTimestampRequired: Boolean = false,
        signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    ) : this(
        expectedTarget = expectedTarget,
        isTimestampRequired = isTimestampRequired,
        signatureAlgorithm = signatureAlgorithm,
        headerNames = emptyList(),
    )

    /** Factories for SOAP creation with explicit application header requirements. */
    public companion object {
        /**
         * Signs the named headers in the supplied order after the Body and optional Timestamp. The
         * borrowed list must stay stable during construction. The creation operation separately
         * checks the overall Reference count against its own limits.
         */
        public fun forRequiredHeaders(
            requiredHeaders: List<XmlExpandedName>,
            expectedTarget: String? = null,
            isTimestampRequired: Boolean = false,
            signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
            maximumHeaders: Int = 16,
        ): XmlSoapSignatureOptions =
            XmlSoapSignatureOptions(
                expectedTarget = expectedTarget,
                isTimestampRequired = isTimestampRequired,
                signatureAlgorithm = signatureAlgorithm,
                headerNames =
                    signatureInputCopy(
                        values = requiredHeaders,
                        maximumEntries = maximumHeaders,
                        inputName = "requiredHeaders",
                        validate = {},
                    ),
            )
    }
}
