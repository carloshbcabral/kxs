package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.NfseDpsFiscalException
import kotlinxmlsigner.fiscal.NfseDpsFiscalRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlText

private const val NAMESPACE = "http://www.sped.fazenda.gov.br/nfse"
private const val ROOT = "DPS"
private const val INFORMATION = "infDPS"
private const val VERSION = "1.01"
private const val MUNICIPALITY_WIDTH = 7
private const val CPF_WIDTH = 11
private const val CNPJ_WIDTH = 14
private const val SERIES_WIDTH = 5
private const val NUMBER_WIDTH = 15
private const val MAXIMUM_OWN_APP_SERIES = 49_999
private const val ID_DIGITS = MUNICIPALITY_WIDTH + 1 + CNPJ_WIDTH + SERIES_WIDTH + NUMBER_WIDTH

internal object NfseDpsDocumentReader {
    fun read(
        xml: String,
        form: NfeWireForm,
        expectedDpsId: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        checkpoint()
        if (
            expectedDpsId.length != ROOT.length + ID_DIGITS ||
                !expectedDpsId.startsWith(ROOT) ||
                !expectedDpsId.drop(ROOT.length).isAsciiDecimal()
        ) {
            invalidIdentity()
        }
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (root?.named(ROOT) != true || root.onlyAttribute("versao") != VERSION) {
            invalidIdentity()
        }
        val wire =
            NfeWireNamespaces.checkStandalone(
                document = document,
                form = form,
                root = XmlName(namespaceUri = NAMESPACE, localName = ROOT, prefix = ""),
                checkpoint = checkpoint,
            )
        requireElementContent(root, checkpoint)
        val children = root.children.filterIsInstance<XmlElement>()
        val information = children.firstOrNull()
        val childCount = if (wire == null) 1 else 2
        if (children.size != childCount || information?.named(INFORMATION) != true) {
            throw NfseDpsFiscalException(NfseDpsFiscalRejection.SIGNATURE_LAYOUT)
        }
        if (information.onlyAttribute("Id") != expectedDpsId) invalidIdentity()
        NfseDpsIdentity(checkpoint).check(information, expectedDpsId)
        val target =
            XmlSameDocumentReferenceTarget(
                referenceUri = "#$expectedDpsId",
                location =
                    XmlElementLocation(
                        elementPath = listOf(0),
                        expectedName =
                            XmlExpandedName(namespaceUri = NAMESPACE, localName = INFORMATION),
                        expectedParentName =
                            XmlExpandedName(namespaceUri = NAMESPACE, localName = ROOT),
                    ),
            )
        return NfeDocumentAdmission(
            document = document,
            target = target,
            signature =
                wire?.let {
                    NfeSignatureLayout(checkpoint).read(it.element, target.referenceUri)
                },
            signaturePath = wire?.path,
        )
    }
}

private class NfseDpsIdentity(private val checkpoint: () -> Unit) {
    fun check(information: XmlElement, expectedDpsId: String) {
        val direct = DirectDpsFields(information, checkpoint)
        if (direct.text("tpAmb") !in setOf("1", "2") || direct.text("tpEmit") != "1") {
            invalidIdentity()
        }
        direct.exclude("subst", "cMotivoEmisTI", "chNFSeRej")
        val municipality = direct.text("cLocEmi")
        if (municipality.length != MUNICIPALITY_WIDTH || !municipality.isAsciiDecimal()) {
            invalidIdentity()
        }
        val registration = registration(DirectDpsFields(direct.required("prest"), checkpoint))
        val series = series(direct.text("serie"))
        val number = number(direct.text("nDPS"))
        if (ROOT + municipality + registration + series + number != expectedDpsId) {
            invalidIdentity()
        }
    }

    private fun registration(provider: DirectDpsFields): String {
        val element = provider.onlyOf("CPF", "CNPJ", "NIF", "cNaoNIF")
        val registration = element.requireText()
        val prefix =
            when {
                element.named("CPF") && registration.length == CPF_WIDTH -> "1"
                element.named("CNPJ") && registration.length == CNPJ_WIDTH -> "2"
                else -> invalidIdentity()
            }
        if (!registration.isAsciiDecimal()) invalidIdentity()
        return prefix + registration.padStart(CNPJ_WIDTH, '0')
    }

    private fun series(value: String): String {
        if (value.length !in 1..SERIES_WIDTH || !value.isAsciiDecimal()) invalidIdentity()
        if (value.toInt() !in 1..MAXIMUM_OWN_APP_SERIES) invalidIdentity()
        return value.padStart(SERIES_WIDTH, '0')
    }

    private fun number(value: String): String {
        if (value.length !in 1..NUMBER_WIDTH || !value.isAsciiDecimal() || value.startsWith('0')) {
            invalidIdentity()
        }
        return value.padStart(NUMBER_WIDTH, '0')
    }
}

private class DirectDpsFields(element: XmlElement, private val checkpoint: () -> Unit) {
    private val fields = element.children.filterIsInstance<XmlElement>()

    fun required(name: String): XmlElement = onlyOf(name)

    fun text(name: String): String = required(name).requireText()

    fun exclude(vararg names: String) {
        for (field in fields) {
            checkpoint()
            if (names.any(field::named)) invalidIdentity()
        }
    }

    fun onlyOf(vararg names: String): XmlElement =
        fields.singleOrNull { field ->
            checkpoint()
            names.any(field::named)
        } ?: invalidIdentity()
}

private fun requireElementContent(root: XmlElement, checkpoint: () -> Unit) {
    for (child in root.children) {
        checkpoint()
        if (child is XmlText && child.value.any { it !in " \t\r\n" }) {
            throw NfseDpsFiscalException(NfseDpsFiscalRejection.SIGNATURE_LAYOUT)
        }
    }
}

private fun XmlElement.named(localName: String): Boolean =
    name.localName == localName && name.namespaceUri == NAMESPACE

private fun XmlElement.onlyAttribute(localName: String): String? =
    attributes
        .singleOrNull()
        ?.takeIf { it.name.localName == localName && it.name.namespaceUri.isEmpty() }
        ?.value

private fun XmlElement.requireText(): String =
    (children.singleOrNull() as? XmlText)?.value ?: invalidIdentity()

private fun String.isAsciiDecimal(): Boolean = all { it in '0'..'9' }

private fun invalidIdentity(): Nothing =
    throw NfseDpsFiscalException(NfseDpsFiscalRejection.INVALID_IDENTITY)
