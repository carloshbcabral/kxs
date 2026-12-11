package kotlinxmlsigner.internal.fiscal

import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.BpeFiscalException
import kotlinxmlsigner.fiscal.BpeFiscalRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlText

internal const val BPE_NAMESPACE = "http://www.portalfiscal.inf.br/bpe"

private const val MODEL = "63"
private const val VERSION = "1.00"
private const val STATE_CODE_WIDTH = 2
private const val SERIES_WIDTH = 3
private const val TICKET_WIDTH = 9
private const val NUMERIC_CODE_WIDTH = 8
private const val YEAR_SUFFIX_MODULUS = 100
private const val MINIMUM_EMISSION_YEAR = 2_000
private const val MAXIMUM_EMISSION_YEAR = 2_099
private const val SECONDS_PER_HOUR = 3_600
private const val MINIMUM_OFFSET_SECONDS = -11 * SECONDS_PER_HOUR
private const val MAXIMUM_OFFSET_SECONDS = 12 * SECONDS_PER_HOUR
private const val OFFSET_TIMESTAMP_LENGTH = 25

/** Admits an ordinary standalone corporate road ticket before shared signing. */
internal object BpeDocumentReader {
    fun read(
        xml: String,
        form: NfeWireForm,
        expectedAccessKey: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        checkpoint()
        if (!isFiscalAccessKey(value = expectedAccessKey, model = MODEL)) invalidIdentity()
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (root == null || !root.named("BPe")) invalidIdentity()
        val wire =
            NfeWireNamespaces.checkStandalone(
                document = document,
                form = form,
                root = XmlName(namespaceUri = BPE_NAMESPACE, localName = "BPe", prefix = ""),
                checkpoint = checkpoint,
            )
        val information = selectInformation(root, signed = wire != null)
        val id = "BPe$expectedAccessKey"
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
                            XmlExpandedName(namespaceUri = BPE_NAMESPACE, localName = "infBPe"),
                        expectedParentName =
                            XmlExpandedName(namespaceUri = BPE_NAMESPACE, localName = "BPe"),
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
        if (information == null || !information.named("infBPe")) invalidLayout()
        if (unsignedChildren.size != 2 || supplement?.named("infBPeSupl") != true) {
            invalidLayout()
        }
        return information
    }

    private fun checkIdentity(information: XmlElement, accessKey: String, checkpoint: () -> Unit) {
        val ide = information.requiredChild("ide", checkpoint)
        requireOrdinaryRoad(ide, checkpoint)
        if (information.directChild("infBPeSub", checkpoint) != null) invalidIdentity()
        val issuer = information.requiredChild("emit", checkpoint)
        val cnpj = issuer.field("CNPJ", checkpoint)
        if (!isFiscalCorporateIdentity(cnpj) || issuer.directChild("CPF", checkpoint) != null) {
            invalidIdentity()
        }
        if (accessKey != assembleAccessKey(ide, cnpj, checkpoint)) invalidIdentity()
    }

    private fun requireOrdinaryRoad(ide: XmlElement, checkpoint: () -> Unit) {
        if (
            ide.field("mod", checkpoint) != MODEL ||
                ide.field("tpBPe", checkpoint) != "0" ||
                ide.field("modal", checkpoint) != "1"
        ) {
            invalidIdentity()
        }
        if (ide.field("tpEmis", checkpoint) != "1") invalidIdentity()
    }

    private fun assembleAccessKey(ide: XmlElement, cnpj: String, checkpoint: () -> Unit): String {
        val state = ide.fixedDecimal("cUF", STATE_CODE_WIDTH, checkpoint)
        val yearMonth = emissionYearMonth(ide.field("dhEmi", checkpoint))
        val series = ide.unpaddedNumber("serie", SERIES_WIDTH, checkpoint)
        val number = ide.unpaddedNumber("nBP", TICKET_WIDTH, checkpoint)
        if (number == "0") invalidIdentity()
        val code = ide.fixedDecimal("cBP", NUMERIC_CODE_WIDTH, checkpoint)
        val digit = ide.fixedDecimal("cDV", 1, checkpoint)
        return state +
            yearMonth +
            cnpj +
            MODEL +
            series.padStart(SERIES_WIDTH, '0') +
            number.padStart(TICKET_WIDTH, '0') +
            '1' +
            code +
            digit
    }

    private fun emissionYearMonth(value: String): String {
        if (value.length != OFFSET_TIMESTAMP_LENGTH || !value.endsWith(":00")) {
            invalidIdentity()
        }
        val date =
            try {
                OffsetDateTime.parse(value)
            } catch (_: DateTimeParseException) {
                invalidIdentity()
            }
        if (
            date.year !in MINIMUM_EMISSION_YEAR..MAXIMUM_EMISSION_YEAR ||
                date.offset.totalSeconds !in MINIMUM_OFFSET_SECONDS..MAXIMUM_OFFSET_SECONDS
        ) {
            invalidIdentity()
        }
        return (date.year % YEAR_SUFFIX_MODULUS).toString().padStart(2, '0') +
            date.monthValue.toString().padStart(2, '0')
    }

    private fun invalidLayout(): Nothing =
        throw BpeFiscalException(BpeFiscalRejection.SIGNATURE_LAYOUT)
}

private fun XmlElement.named(localName: String): Boolean =
    name.namespaceUri == BPE_NAMESPACE && name.localName == localName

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
    throw BpeFiscalException(BpeFiscalRejection.INVALID_IDENTITY)
