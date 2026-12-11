package kotlinxmlsigner.internal.fiscal

import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.MdfeFiscalException
import kotlinxmlsigner.fiscal.MdfeFiscalRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal const val MDFE_NAMESPACE = "http://www.portalfiscal.inf.br/mdfe"

private const val MODEL = "58"
private const val VERSION = "3.00"
private const val STATE_CODE_WIDTH = 2
private const val SERIES_WIDTH = 3
private const val MANIFEST_WIDTH = 9
private const val NUMERIC_CODE_WIDTH = 8
private const val CNPJ_BODY_LENGTH = 12
private const val CNPJ_FIRST_DIGIT_END = 13
private const val CNPJ_LENGTH = 14
private const val YEAR_SUFFIX_MODULUS = 100
private const val MAXIMUM_EMISSION_YEAR = 9_999
private const val UTC_TIMESTAMP_LENGTH = 20
private const val OFFSET_TIMESTAMP_LENGTH = 25

/** Admits the numerical, ordinary own-cargo road variant before shared signing. */
internal object MdfeDocumentReader {
    fun read(
        xml: String,
        form: NfeWireForm,
        expectedAccessKey: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        checkpoint()
        if (
            !isFiscalAccessKey(value = expectedAccessKey, model = MODEL) ||
                !expectedAccessKey.isDecimal()
        ) {
            invalidIdentity()
        }
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (root == null || !root.named("MDFe")) invalidIdentity()
        val wire = NfeWireNamespaces.checkMdfe(document, form, checkpoint)
        val information = selectInformation(root, signed = wire != null)
        val id = "MDFe$expectedAccessKey"
        if (information.attribute("versao") != VERSION || information.attribute("Id") != id) {
            invalidIdentity()
        }
        checkIdentity(information, expectedAccessKey, checkpoint)
        if (form == NfeWireForm.UNSIGNED) {
            requireCompactFiscalInput(
                document = document,
                root = root,
                checkpoint = checkpoint,
                rejectLayout = ::invalidLayout,
            )
        }
        val target =
            XmlSameDocumentReferenceTarget(
                referenceUri = "#$id",
                location =
                    XmlElementLocation(
                        elementPath = listOf(0),
                        expectedName =
                            XmlExpandedName(namespaceUri = MDFE_NAMESPACE, localName = "infMDFe"),
                        expectedParentName =
                            XmlExpandedName(namespaceUri = MDFE_NAMESPACE, localName = "MDFe"),
                    ),
            )
        val signature = wire?.let {
            NfeSignatureLayout(checkpoint).read(it.element, target.referenceUri)
        }
        return NfeDocumentAdmission(
            document = document,
            target = target,
            signature = signature,
            signaturePath = wire?.path,
        )
    }

    private fun selectInformation(root: XmlElement, signed: Boolean): XmlElement {
        val children = root.children.filterIsInstance<XmlElement>()
        val unsignedChildren = if (!signed) children else children.dropLast(1)
        val information = unsignedChildren.firstOrNull()
        val supplement = unsignedChildren.getOrNull(1)
        if (information == null || !information.named("infMDFe")) invalidLayout()
        if (unsignedChildren.size > 2 || (supplement != null && !supplement.named("infMDFeSupl"))) {
            invalidLayout()
        }
        return information
    }

    private fun checkIdentity(information: XmlElement, accessKey: String, checkpoint: () -> Unit) {
        val ide = information.requiredChild("ide", checkpoint)
        requireOrdinaryRoad(ide, checkpoint)
        val modal = information.requiredChild("infModal", checkpoint)
        if (
            modal.attribute("versaoModal") != VERSION ||
                modal.children.filterIsInstance<XmlElement>().singleOrNull()?.named("rodo") != true
        ) {
            invalidIdentity()
        }
        if (
            information.directChild("infPAA", checkpoint) != null ||
                information.directChild("infSolicNFF", checkpoint) != null
        ) {
            invalidIdentity()
        }
        val issuer = information.requiredChild("emit", checkpoint)
        val cnpj = issuer.field("CNPJ", checkpoint)
        if (!isCorporateIdentity(cnpj) || issuer.directChild("CPF", checkpoint) != null) {
            invalidIdentity()
        }
        if (accessKey != assembleAccessKey(ide, cnpj, checkpoint)) invalidIdentity()
    }

    private fun requireOrdinaryRoad(ide: XmlElement, checkpoint: () -> Unit) {
        if (
            ide.field("mod", checkpoint) != MODEL ||
                ide.field("tpEmit", checkpoint) != "2" ||
                ide.field("modal", checkpoint) != "1"
        ) {
            invalidIdentity()
        }
        if (ide.field("tpEmis", checkpoint) != "1" || ide.field("procEmi", checkpoint) != "0") {
            invalidIdentity()
        }
    }

    private fun assembleAccessKey(ide: XmlElement, cnpj: String, checkpoint: () -> Unit): String {
        val state = ide.fixedDecimal("cUF", STATE_CODE_WIDTH, checkpoint)
        val yearMonth = emissionYearMonth(ide.field("dhEmi", checkpoint))
        val series = ide.unpaddedNumber("serie", SERIES_WIDTH, checkpoint)
        val number = ide.unpaddedNumber("nMDF", MANIFEST_WIDTH, checkpoint)
        if (number == "0") invalidIdentity()
        val code = ide.fixedDecimal("cMDF", NUMERIC_CODE_WIDTH, checkpoint)
        val digit = ide.fixedDecimal("cDV", 1, checkpoint)
        return state +
            yearMonth +
            cnpj +
            MODEL +
            series.padStart(SERIES_WIDTH, '0') +
            number.padStart(MANIFEST_WIDTH, '0') +
            '1' +
            code +
            digit
    }

    private fun emissionYearMonth(value: String): String {
        if (value.length != UTC_TIMESTAMP_LENGTH && value.length != OFFSET_TIMESTAMP_LENGTH) {
            invalidIdentity()
        }
        val date =
            try {
                OffsetDateTime.parse(value)
            } catch (_: DateTimeParseException) {
                invalidIdentity()
            }
        if (date.year !in 1..MAXIMUM_EMISSION_YEAR) invalidIdentity()
        return (date.year % YEAR_SUFFIX_MODULUS).toString().padStart(2, '0') +
            date.monthValue.toString().padStart(2, '0')
    }

    private fun isCorporateIdentity(value: String): Boolean =
        value.length == CNPJ_LENGTH &&
            value != "00000000000000" &&
            value.isDecimal() &&
            value[CNPJ_BODY_LENGTH] - '0' == fiscalModulo11(value, length = CNPJ_BODY_LENGTH) &&
            value[CNPJ_FIRST_DIGIT_END] - '0' ==
                fiscalModulo11(value, length = CNPJ_FIRST_DIGIT_END)

    private fun invalidLayout(): Nothing =
        throw MdfeFiscalException(MdfeFiscalRejection.SIGNATURE_LAYOUT)
}

private fun XmlElement.named(localName: String): Boolean =
    name.namespaceUri == MDFE_NAMESPACE && name.localName == localName

private fun XmlElement.attribute(localName: String): String? =
    attributes
        .singleOrNull { it.name.localName == localName && it.name.namespaceUri.isEmpty() }
        ?.value

private fun XmlElement.directChild(localName: String, checkpoint: () -> Unit): XmlElement? {
    var match: XmlElement? = null
    for (child in children) {
        checkpoint()
        if (child is XmlElement && child.named(localName)) {
            if (match != null) invalidIdentity()
            match = child
        }
    }
    return match
}

private fun XmlElement.requiredChild(localName: String, checkpoint: () -> Unit): XmlElement =
    directChild(localName, checkpoint) ?: invalidIdentity()

private fun XmlElement.field(localName: String, checkpoint: () -> Unit): String =
    (requiredChild(localName, checkpoint).children.singleOrNull() as? XmlText)?.value
        ?: invalidIdentity()

private fun XmlElement.fixedDecimal(
    localName: String,
    width: Int,
    checkpoint: () -> Unit,
): String {
    val value = field(localName, checkpoint)
    if (value.length != width || !value.isDecimal()) invalidIdentity()
    return value
}

private fun XmlElement.unpaddedNumber(
    localName: String,
    width: Int,
    checkpoint: () -> Unit,
): String {
    val value = field(localName, checkpoint)
    val hasLeadingZero = value.length > 1 && value.startsWith('0')
    if (value.length !in 1..width || !value.isDecimal() || hasLeadingZero) {
        invalidIdentity()
    }
    return value
}

private fun String.isDecimal(): Boolean = all { it in '0'..'9' }

private fun invalidIdentity(): Nothing =
    throw MdfeFiscalException(MdfeFiscalRejection.INVALID_IDENTITY)
