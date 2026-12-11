package kotlinxmlsigner.internal.fiscal

import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.CteFiscalException
import kotlinxmlsigner.fiscal.CteFiscalRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal const val CTE_NAMESPACE = "http://www.portalfiscal.inf.br/cte"

private const val CORPORATE_BODY_DIGITS = 12
private const val CORPORATE_FIRST_DIGIT_END = 13
private const val CORPORATE_TOTAL_LENGTH = 14
private const val ISSUER_YEAR_SUFFIX_MODULUS = 100
private const val MAXIMUM_EMISSION_YEAR = 9_999
private const val UTC_EMISSION_TIMESTAMP_LENGTH = 20
private const val OFFSET_EMISSION_TIMESTAMP_LENGTH = 25
private const val TRANSPORT_CODE_LENGTH = 8
private val unsupportedInformationForms = setOf("infPAA", "infSolicNFF", "infCteComp")

/** Admits the exact standalone CT-e scope before the shared fiscal algorithms run. */
internal object CteDocumentReader {
    private const val MODEL = "57"
    private const val VERSION = "4.00"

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
        if (root == null || !root.named("CTe")) invalidIdentity()
        val wire = NfeWireNamespaces.checkCte(document, form, checkpoint)
        val children = root.children.filterIsInstance<XmlElement>()
        val unsignedChildren = if (wire == null) children else children.dropLast(1)
        val information = unsignedChildren.firstOrNull()
        val supplement = unsignedChildren.getOrNull(1)
        if (information == null || !information.named("infCte")) invalidLayout()
        if (unsignedChildren.size > 2 || (supplement != null && !supplement.named("infCTeSupl"))) {
            invalidLayout()
        }
        val id = "CTe$expectedAccessKey"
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
                            XmlExpandedName(namespaceUri = CTE_NAMESPACE, localName = "infCte"),
                        expectedParentName =
                            XmlExpandedName(namespaceUri = CTE_NAMESPACE, localName = "CTe"),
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

    private fun checkIdentity(information: XmlElement, accessKey: String, checkpoint: () -> Unit) {
        val ide = information.requiredChild("ide", checkpoint)
        if (ide.field("mod", checkpoint) != MODEL || ide.field("tpCTe", checkpoint) != "0") {
            invalidIdentity()
        }
        if (ide.field("tpEmis", checkpoint) != "1" || ide.field("modal", checkpoint) != "01") {
            invalidIdentity()
        }
        val modal =
            information
                .requiredChild("infCTeNorm", checkpoint)
                .requiredChild("infModal", checkpoint)
        if (
            modal.attribute("versaoModal") != VERSION ||
                modal.children.filterIsInstance<XmlElement>().singleOrNull()?.named("rodo") != true
        ) {
            invalidIdentity()
        }
        if (information.hasAlternativeInformation(checkpoint)) invalidIdentity()
        val issuer = information.requiredChild("emit", checkpoint)
        val cnpj = issuer.field("CNPJ", checkpoint)
        if (
            !isCorporateIdentity(cnpj) || issuer.directChild(checkpoint) { it.named("CPF") } != null
        ) {
            invalidIdentity()
        }
        val state = ide.decimal("cUF", 2, checkpoint)
        val yearMonth = emissionYearMonth(ide.field("dhEmi", checkpoint))
        val series = ide.decimal("serie", 3, checkpoint)
        val number = ide.decimal("nCT", 9, checkpoint)
        val code = ide.field("cCT", checkpoint)
        val digit = ide.field("cDV", checkpoint)
        if (code.length != TRANSPORT_CODE_LENGTH || digit.length != 1 || number == "000000000") {
            invalidIdentity()
        }
        if (accessKey != "$state$yearMonth$cnpj$MODEL$series${number}1$code$digit") {
            invalidIdentity()
        }
    }

    private fun emissionYearMonth(value: String): String {
        if (
            value.length != UTC_EMISSION_TIMESTAMP_LENGTH &&
                value.length != OFFSET_EMISSION_TIMESTAMP_LENGTH
        ) {
            invalidIdentity()
        }
        val date =
            try {
                OffsetDateTime.parse(value)
            } catch (_: DateTimeParseException) {
                invalidIdentity()
            }
        if (date.year !in 1..MAXIMUM_EMISSION_YEAR) invalidIdentity()
        return (date.year % ISSUER_YEAR_SUFFIX_MODULUS).toString().padStart(2, '0') +
            date.monthValue.toString().padStart(2, '0')
    }

    private fun XmlElement.named(localName: String): Boolean =
        name.namespaceUri == CTE_NAMESPACE && name.localName == localName

    private fun XmlElement.hasAlternativeInformation(checkpoint: () -> Unit): Boolean =
        directChild(checkpoint) { child ->
            child.name.namespaceUri == CTE_NAMESPACE &&
                child.name.localName in unsupportedInformationForms
        } != null

    private fun XmlElement.attribute(localName: String): String? =
        attributes
            .singleOrNull {
                it.name.localName == localName && it.name.namespaceUri.isEmpty()
            }
            ?.value

    private fun XmlElement.directChild(
        checkpoint: () -> Unit,
        matches: (XmlElement) -> Boolean,
    ): XmlElement? {
        var match: XmlElement? = null
        for (child in children) {
            checkpoint()
            if (child is XmlElement && matches(child)) {
                if (match != null) invalidIdentity()
                match = child
            }
        }
        return match
    }

    private fun XmlElement.requiredChild(localName: String, checkpoint: () -> Unit): XmlElement =
        directChild(checkpoint) { it.named(localName) } ?: invalidIdentity()

    private fun XmlElement.field(localName: String, checkpoint: () -> Unit): String =
        (requiredChild(localName, checkpoint).children.singleOrNull() as? XmlText)?.value
            ?: invalidIdentity()

    private fun XmlElement.decimal(localName: String, width: Int, checkpoint: () -> Unit): String {
        val value = field(localName, checkpoint)
        if (value.length !in 1..width || value.any { it !in '0'..'9' }) invalidIdentity()
        return value.padStart(width, '0')
    }

    private fun invalidIdentity(): Nothing =
        throw CteFiscalException(CteFiscalRejection.INVALID_IDENTITY)
}

private fun invalidLayout(): Nothing = throw CteFiscalException(CteFiscalRejection.SIGNATURE_LAYOUT)

private fun isCorporateIdentity(value: String): Boolean =
    value.length == CORPORATE_TOTAL_LENGTH &&
        value != "00000000000000" &&
        value.take(CORPORATE_BODY_DIGITS).all { it in '0'..'9' || it in 'A'..'Z' } &&
        value[CORPORATE_BODY_DIGITS] - '0' ==
            fiscalModulo11(value, length = CORPORATE_BODY_DIGITS) &&
        value[CORPORATE_FIRST_DIGIT_END] - '0' ==
            fiscalModulo11(value, length = CORPORATE_FIRST_DIGIT_END)
