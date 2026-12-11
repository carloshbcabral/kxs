package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

internal data class NfeInutilizationIdentity(
    val stateCode: String,
    val year: String,
    val cnpj: String,
    val model: NfeDocumentModel,
    val series: Int,
    val firstNumber: Int,
    val lastNumber: Int,
    val environment: String,
)

internal enum class NfeInutilizationTargetRejection {
    INVALID_EXPECTED_IDENTITY,
    WRONG_DOCUMENT,
    INVALID_VERSION,
    MISPLACED_INFORMATION,
    INVALID_INFORMATION_FIELDS,
    REQUEST_IDENTITY_MISMATCH,
    REQUEST_ID_MISMATCH,
}

internal class NfeInutilizationTargetException(val reason: NfeInutilizationTargetRejection) :
    IllegalArgumentException("NF-e inutilization signing target rejected: ${reason.name}.")

/** Selects the infInut signed by the issuer of an inutilization request. */
internal object NfeInutilizationTarget {
    private const val NAMESPACE = "http://www.portalfiscal.inf.br/nfe"
    private const val VERSION = "4.00"
    private const val SERIES_WIDTH = 3
    private const val NUMBER_WIDTH = 9
    private const val MAX_SERIES = 999
    private const val MAX_NUMBER = 999_999_999

    private val stateCodes =
        setOf(
            "11",
            "12",
            "13",
            "14",
            "15",
            "16",
            "17",
            "21",
            "22",
            "23",
            "24",
            "25",
            "26",
            "27",
            "28",
            "29",
            "31",
            "32",
            "33",
            "35",
            "41",
            "42",
            "43",
            "50",
            "51",
            "52",
            "53",
        )
    private val cnpjFormat = Regex("[0-9A-Z]{12}[0-9]{2}")

    fun select(
        document: XmlDocument,
        expected: NfeInutilizationIdentity,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget {
        checkpoint()
        val expectedId = validatedId(expected)
        val root =
            elements(
                    nodes = document.children,
                    limit = 1,
                    reason = NfeInutilizationTargetRejection.WRONG_DOCUMENT,
                    checkpoint = checkpoint,
                )
                .singleOrNull()
        if (root == null || !root.named("inutNFe")) {
            reject(NfeInutilizationTargetRejection.WRONG_DOCUMENT)
        }
        if (root.onlyAttribute("versao") != VERSION) {
            reject(NfeInutilizationTargetRejection.INVALID_VERSION)
        }

        val layout =
            elements(
                nodes = root.children,
                limit = 2,
                reason = NfeInutilizationTargetRejection.MISPLACED_INFORMATION,
                checkpoint = checkpoint,
            )
        val information = layout.firstOrNull()
        val isSignaturePlacementAllowed =
            layout.size != 2 ||
                layout[1].named(localName = "Signature", namespace = SignatureAlgorithms.NAMESPACE)
        if (information == null || !information.named("infInut") || !isSignaturePlacementAllowed) {
            reject(NfeInutilizationTargetRejection.MISPLACED_INFORMATION)
        }
        checkFields(information, expected, checkpoint)
        if (information.onlyAttribute("Id") != expectedId) {
            reject(NfeInutilizationTargetRejection.REQUEST_ID_MISMATCH)
        }
        return XmlSameDocumentReferenceTarget(
            referenceUri = "#$expectedId",
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = "infInut"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = NAMESPACE, localName = "inutNFe"),
                ),
        )
    }

    private fun validatedId(value: NfeInutilizationIdentity): String {
        val isYearValid = value.year.length == 2 && value.year.all { it in '0'..'9' }
        val isIssuerValid = value.stateCode in stateCodes && cnpjFormat.matches(value.cnpj)
        val isRangeValid =
            value.firstNumber in 1..MAX_NUMBER && value.lastNumber in value.firstNumber..MAX_NUMBER
        val areSeriesAndEnvironmentValid =
            value.series in 0..MAX_SERIES && isKnownEnvironment(value.environment)
        if (!isYearValid || !isIssuerValid || !isRangeValid) {
            reject(NfeInutilizationTargetRejection.INVALID_EXPECTED_IDENTITY)
        }
        if (!areSeriesAndEnvironmentValid) {
            reject(NfeInutilizationTargetRejection.INVALID_EXPECTED_IDENTITY)
        }
        return buildString {
            append("ID", value.stateCode, value.year, value.cnpj, value.model.wireCode)
            append(value.series.toString().padStart(SERIES_WIDTH, '0'))
            append(value.firstNumber.toString().padStart(NUMBER_WIDTH, '0'))
            append(value.lastNumber.toString().padStart(NUMBER_WIDTH, '0'))
        }
    }

    private fun isKnownEnvironment(value: String): Boolean = value == "1" || value == "2"

    private fun checkFields(
        information: XmlElement,
        expected: NfeInutilizationIdentity,
        checkpoint: () -> Unit,
    ) {
        val identityFields =
            listOf(
                "tpAmb" to expected.environment,
                "xServ" to "INUTILIZAR",
                "cUF" to expected.stateCode,
                "ano" to expected.year,
                "CNPJ" to expected.cnpj,
                "mod" to expected.model.wireCode,
                "serie" to expected.series.toString(),
                "nNFIni" to expected.firstNumber.toString(),
                "nNFFin" to expected.lastNumber.toString(),
            )
        val fieldCount = identityFields.size + 1
        val fields =
            elements(
                nodes = information.children,
                limit = fieldCount,
                reason = NfeInutilizationTargetRejection.INVALID_INFORMATION_FIELDS,
                checkpoint = checkpoint,
            )
        if (
            fields.size != fieldCount ||
                !fields.last().named("xJust") ||
                fields.any { it.attributes.isNotEmpty() }
        ) {
            reject(NfeInutilizationTargetRejection.INVALID_INFORMATION_FIELDS)
        }
        for ((position, field) in identityFields.withIndex()) {
            checkpoint()
            val element = fields[position]
            if (!element.named(field.first)) {
                reject(NfeInutilizationTargetRejection.INVALID_INFORMATION_FIELDS)
            }
            if (!element.matchesText(field.second, checkpoint)) {
                reject(NfeInutilizationTargetRejection.REQUEST_IDENTITY_MISMATCH)
            }
        }
    }

    private fun XmlElement.matchesText(expected: String, checkpoint: () -> Unit): Boolean {
        var offset = 0
        for (node in children) {
            checkpoint()
            val isMatch =
                when (node) {
                    is XmlElement -> false
                    is XmlText ->
                        expected.regionMatches(
                            thisOffset = offset,
                            other = node.value,
                            otherOffset = 0,
                            length = node.value.length,
                        )
                    is XmlComment,
                    is XmlInstruction -> true
                }
            if (!isMatch) {
                return false
            }
            if (node is XmlText) {
                offset += node.value.length
            }
        }
        return offset == expected.length
    }

    private fun elements(
        nodes: List<XmlNode>,
        limit: Int,
        reason: NfeInutilizationTargetRejection,
        checkpoint: () -> Unit,
    ): List<XmlElement> {
        val result = ArrayList<XmlElement>(limit)
        for (node in nodes) {
            checkpoint()
            when (node) {
                is XmlElement -> {
                    if (result.size == limit) reject(reason)
                    result.add(node)
                }
                is XmlText -> {
                    if (node.value.any { it !in " \t\r\n" }) reject(reason)
                }
                is XmlComment,
                is XmlInstruction -> {}
            }
        }
        return result
    }

    private fun XmlElement.named(localName: String, namespace: String = NAMESPACE): Boolean =
        name.localName == localName && name.namespaceUri == namespace

    private fun XmlElement.onlyAttribute(localName: String): String? =
        attributes
            .singleOrNull()
            ?.takeIf { it.name.namespaceUri.isEmpty() && it.name.localName == localName }
            ?.value

    private fun reject(reason: NfeInutilizationTargetRejection): Nothing =
        throw NfeInutilizationTargetException(reason)
}
