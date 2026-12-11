package kotlinxmlsigner.internal.fiscal

import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.Nf3eFiscalException
import kotlinxmlsigner.fiscal.Nf3eFiscalRejection
import kotlinxmlsigner.fiscal.NfcomFiscalException
import kotlinxmlsigner.fiscal.NfcomFiscalRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlText

internal enum class SingleSiteFiscalProfile(
    val namespaceUri: String,
    val documentName: String,
    val model: String,
    val normalPurpose: String,
) {
    NF3E(
        namespaceUri = "http://www.portalfiscal.inf.br/nf3e",
        documentName = "NF3e",
        model = "66",
        normalPurpose = "1",
    ),
    NFCOM(
        namespaceUri = "http://www.portalfiscal.inf.br/nfcom",
        documentName = "NFCom",
        model = "62",
        normalPurpose = "0",
    );

    val informationName: String = "inf$documentName"
    val supplementName: String = "${informationName}Supl"
    val qrName: String = "qrCod$documentName"
    val purposeName: String = "fin$documentName"

    fun invalidIdentity(): Nothing =
        when (this) {
            NF3E -> throw Nf3eFiscalException(Nf3eFiscalRejection.INVALID_IDENTITY)
            NFCOM -> throw NfcomFiscalException(NfcomFiscalRejection.INVALID_IDENTITY)
        }

    fun invalidLayout(): Nothing =
        when (this) {
            NF3E -> throw Nf3eFiscalException(Nf3eFiscalRejection.SIGNATURE_LAYOUT)
            NFCOM -> throw NfcomFiscalException(NfcomFiscalRejection.SIGNATURE_LAYOUT)
        }
}

private const val VERSION = "1.00"
private const val NORMAL_EMISSION = "1"
private const val NORMAL_BILLING = "0"
private const val SINGLE_SITE = "0"
private const val STATE_CODE_WIDTH = 2
private const val SERIES_WIDTH = 3
private const val INVOICE_WIDTH = 9
private const val NUMERIC_CODE_WIDTH = 7
private const val YEAR_SUFFIX_MODULUS = 100
private const val MINIMUM_EMISSION_YEAR = 2_000
private const val MAXIMUM_EMISSION_YEAR = 2_099
private const val SECONDS_PER_HOUR = 3_600
private const val MINIMUM_OFFSET_SECONDS = -11 * SECONDS_PER_HOUR
private const val MAXIMUM_OFFSET_SECONDS = 12 * SECONDS_PER_HOUR
private const val OFFSET_TIMESTAMP_LENGTH = 25

/** Admits the shared NF3e and NFCom standalone shape and exact fiscal signature target. */
internal class SingleSiteFiscalDocumentReader(private val profile: SingleSiteFiscalProfile) {
    private val identity = SingleSiteFiscalIdentity(profile)

    fun read(
        xml: String,
        form: NfeWireForm,
        expectedAccessKey: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        checkpoint()
        if (!isFiscalAccessKey(value = expectedAccessKey, model = profile.model)) {
            profile.invalidIdentity()
        }
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (root == null || !root.named(profile, profile.documentName)) profile.invalidIdentity()
        val wire =
            NfeWireNamespaces.checkStandalone(
                document = document,
                form = form,
                root =
                    XmlName(
                        namespaceUri = profile.namespaceUri,
                        localName = profile.documentName,
                        prefix = "",
                    ),
                checkpoint = checkpoint,
            )
        val information = selectInformation(root, signed = wire != null)
        val id = profile.documentName + expectedAccessKey
        if (information.attribute("versao") != VERSION || information.attribute("Id") != id) {
            profile.invalidIdentity()
        }
        identity.check(information, expectedAccessKey, checkpoint)
        if (form == NfeWireForm.UNSIGNED) {
            requireCompactFiscalInput(
                document = document,
                root = root,
                checkpoint = checkpoint,
                rejectLayout = profile::invalidLayout,
            )
        }
        val target = targetFor(id)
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

    private fun targetFor(id: String): XmlSameDocumentReferenceTarget =
        XmlSameDocumentReferenceTarget(
            referenceUri = "#$id",
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName =
                        XmlExpandedName(
                            namespaceUri = profile.namespaceUri,
                            localName = profile.informationName,
                        ),
                    expectedParentName =
                        XmlExpandedName(
                            namespaceUri = profile.namespaceUri,
                            localName = profile.documentName,
                        ),
                ),
        )

    private fun selectInformation(root: XmlElement, signed: Boolean): XmlElement {
        val children = root.children.filterIsInstance<XmlElement>()
        val unsignedChildren = if (!signed) children else children.dropLast(1)
        val information = unsignedChildren.firstOrNull()
        val supplement = unsignedChildren.getOrNull(1)
        if (information == null || !information.named(profile, profile.informationName)) {
            profile.invalidLayout()
        }
        if (
            unsignedChildren.size != 2 || supplement?.named(profile, profile.supplementName) != true
        ) {
            profile.invalidLayout()
        }
        val qrCode = supplement.children.filterIsInstance<XmlElement>().singleOrNull()
        if (qrCode?.named(profile, profile.qrName) != true) profile.invalidLayout()
        return information
    }
}

private class SingleSiteFiscalIdentity(private val profile: SingleSiteFiscalProfile) {
    fun check(information: XmlElement, accessKey: String, checkpoint: () -> Unit) {
        val ide = information.requiredChild("ide", checkpoint)
        if (
            ide.field("mod", checkpoint) != profile.model ||
                ide.field(profile.purposeName, checkpoint) != profile.normalPurpose ||
                ide.field("tpEmis", checkpoint) != NORMAL_EMISSION
        ) {
            profile.invalidIdentity()
        }
        if (
            ide.field("nSiteAutoriz", checkpoint) != SINGLE_SITE ||
                information.directChild("gSub", checkpoint) != null
        ) {
            profile.invalidIdentity()
        }
        if (profile == SingleSiteFiscalProfile.NFCOM) {
            checkNormalBilling(information, ide, checkpoint)
        }
        val issuer = information.requiredChild("emit", checkpoint)
        val cnpj = issuer.field("CNPJ", checkpoint)
        if (!isFiscalCorporateIdentity(cnpj) || issuer.directChild("CPF", checkpoint) != null) {
            profile.invalidIdentity()
        }
        if (accessKey != assembleAccessKey(ide, cnpj, checkpoint)) profile.invalidIdentity()
    }

    private fun checkNormalBilling(
        information: XmlElement,
        ide: XmlElement,
        checkpoint: () -> Unit,
    ) {
        if (ide.field("tpFat", checkpoint) != NORMAL_BILLING) profile.invalidIdentity()
        information.requiredChild("gFat", checkpoint)
        if (
            information.directChild("gFatCentral", checkpoint) != null ||
                information.directChild("gCofat", checkpoint) != null
        ) {
            profile.invalidIdentity()
        }
    }

    private fun assembleAccessKey(ide: XmlElement, cnpj: String, checkpoint: () -> Unit): String {
        val state = ide.fixedDecimal("cUF", STATE_CODE_WIDTH, checkpoint)
        val yearMonth = emissionYearMonth(ide.field("dhEmi", checkpoint))
        val series = ide.unpaddedNumber("serie", SERIES_WIDTH, checkpoint)
        val number = ide.unpaddedNumber("nNF", INVOICE_WIDTH, checkpoint)
        if (number == "0") profile.invalidIdentity()
        val code = ide.fixedDecimal("cNF", NUMERIC_CODE_WIDTH, checkpoint)
        val digit = ide.fixedDecimal("cDV", 1, checkpoint)
        return state +
            yearMonth +
            cnpj +
            profile.model +
            series.padStart(SERIES_WIDTH, '0') +
            number.padStart(INVOICE_WIDTH, '0') +
            NORMAL_EMISSION +
            SINGLE_SITE +
            code +
            digit
    }

    private fun emissionYearMonth(value: String): String {
        if (value.length != OFFSET_TIMESTAMP_LENGTH || !value.endsWith(":00")) {
            profile.invalidIdentity()
        }
        val date =
            try {
                OffsetDateTime.parse(value)
            } catch (_: DateTimeParseException) {
                profile.invalidIdentity()
            }
        if (
            date.year !in MINIMUM_EMISSION_YEAR..MAXIMUM_EMISSION_YEAR ||
                date.offset.totalSeconds !in MINIMUM_OFFSET_SECONDS..MAXIMUM_OFFSET_SECONDS
        ) {
            profile.invalidIdentity()
        }
        return (date.year % YEAR_SUFFIX_MODULUS).toString().padStart(2, '0') +
            date.monthValue.toString().padStart(2, '0')
    }

    private fun XmlElement.directChild(localName: String, checkpoint: () -> Unit): XmlElement? {
        var match: XmlElement? = null
        for (child in children) {
            checkpoint()
            if (child is XmlElement && child.named(profile, localName)) {
                if (match != null) profile.invalidIdentity()
                match = child
            }
        }
        return match
    }

    private fun XmlElement.requiredChild(localName: String, checkpoint: () -> Unit): XmlElement =
        directChild(localName, checkpoint) ?: profile.invalidIdentity()

    private fun XmlElement.field(localName: String, checkpoint: () -> Unit): String =
        (requiredChild(localName, checkpoint).children.singleOrNull() as? XmlText)?.value
            ?: profile.invalidIdentity()

    private fun XmlElement.fixedDecimal(
        localName: String,
        width: Int,
        checkpoint: () -> Unit,
    ): String {
        val value = field(localName, checkpoint)
        if (value.length != width || !value.isDecimal()) profile.invalidIdentity()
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
            profile.invalidIdentity()
        }
        return value
    }

    private fun String.isDecimal(): Boolean = all { it in '0'..'9' }
}

private fun XmlElement.named(profile: SingleSiteFiscalProfile, localName: String): Boolean =
    name.namespaceUri == profile.namespaceUri && name.localName == localName

private fun XmlElement.attribute(localName: String): String? =
    attributes
        .singleOrNull { it.name.localName == localName && it.name.namespaceUri.isEmpty() }
        ?.value
