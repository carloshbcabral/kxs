package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration

internal const val XML_REFERENCE_MATRIX: String = "reference-engine-contract-v1"
internal const val XML_REFERENCE_MATRIX_SHA256: String =
    "bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15"
internal const val XML_REFERENCE_CASE_COUNT: Int = 70

internal enum class XmlReferenceOutcome {
    ELEMENT,
    DOCUMENT,
    IDENTITY_DISTINCT,
    DECODED_FRAGMENT,
    REJECT,
    CANCELLED,
    ISOLATED_CONCURRENT_SELECTIONS,
}

internal data class XmlReferenceInput(
    val xml: String,
    val registrations: List<XmlIdRegistration>,
    val isXmlIdProcessing: Boolean,
    val isReferencePresent: Boolean,
    val uri: String?,
)

internal data class XmlReferenceExpected(
    val outcome: XmlReferenceOutcome,
    val reason: XmlReferenceRejection? = null,
    val elementPath: List<Int>? = null,
    val areCommentsEligible: Boolean? = null,
    val decodedValue: String? = null,
)

internal data class XmlReferenceTestLimits(
    val maxUriUtf8Bytes: Int = 256,
    val maxIdValueUtf8Bytes: Int = 64,
    val maxIdClaims: Int = 16,
)

internal data class XmlReferenceAlias(
    val uri: String,
    val elementPath: List<Int>,
    val areCommentsEligible: Boolean,
)

internal data class XmlReferenceOperations(
    val fragment: String? = null,
    val expectedElementPath: List<Int>? = null,
    val resolvedElementPath: List<Int>? = null,
    val sourceUriPath: List<Int>? = null,
    val sourceUriNamespace: String = "",
    val sourceUriLocalName: String = "URI",
    val aliases: List<XmlReferenceAlias> = emptyList(),
    val concurrency: Int = 2,
)

internal data class XmlReferenceChecks(
    val normalizedXmlId: String? = null,
    val genericCanonical: String? = null,
    val snapshotCanonical: String? = null,
    val canonicalWithComments: String? = null,
    val canonicalWithoutComments: String? = null,
    val mappedUri: String? = null,
    val parsedSourceUri: String? = null,
    val parsedXmlId: String? = null,
    val collapsedXmlId: String? = null,
    val elementNamespace: String? = null,
    val elementLocalName: String? = null,
    val namespaces: Map<String, String> = emptyMap(),
    val idMappings: Map<String, List<Int>> = emptyMap(),
    val claims: Int? = null,
    val redactedValues: List<String> = emptyList(),
    val hasDocumentPiRequirement: Boolean = false,
    val hasSourceOnlyIndexRequirement: Boolean = false,
    val hasNoResolverRequirement: Boolean = false,
)

internal data class XmlReferenceVector(
    val id: String,
    val input: XmlReferenceInput,
    val expected: XmlReferenceExpected,
    val limits: XmlReferenceTestLimits,
    val operations: XmlReferenceOperations,
    val checks: XmlReferenceChecks,
    val sourceJsonBase64: String,
)

internal object XmlReferenceVectors {
    fun all(): List<XmlReferenceVector> =
        XmlReferenceVectors1.values +
            XmlReferenceVectors2.values +
            XmlReferenceVectors3.values +
            XmlReferenceVectors4.values +
            XmlReferenceVectors5.values +
            XmlReferenceVectors6.values +
            XmlReferenceVectors7.values
}
