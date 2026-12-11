package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal enum class NfeDocumentModel(val wireCode: String) {
    NFE("55"),
    NFCE("65"),
}

internal enum class NfeTargetRejection {
    INVALID_EXPECTED_ACCESS_KEY,
    WRONG_DOCUMENT,
    MISPLACED_INVOICE_INFORMATION,
    INVALID_INFORMATION_VERSION,
    ACCESS_KEY_MISMATCH,
    DOCUMENT_MODEL_MISMATCH,
}

internal class NfeTargetException(val reason: NfeTargetRejection) :
    IllegalArgumentException("NF-e signing target rejected: ${reason.name}.")

/** Selects the ordinary NF-e 4.00 document target from the caller-owned parse. */
internal object NfeSigningTarget {
    private const val NAMESPACE = "http://www.portalfiscal.inf.br/nfe"

    fun select(
        document: XmlDocument,
        expectedAccessKey: String,
        expectedModel: NfeDocumentModel,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget {
        checkpoint()
        if (!isAccessKey(expectedAccessKey, expectedModel)) {
            reject(NfeTargetRejection.INVALID_EXPECTED_ACCESS_KEY)
        }
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (root == null || !root.named("NFe")) reject(NfeTargetRejection.WRONG_DOCUMENT)
        val information = root.onlyChild("infNFe", checkpoint)
        val firstElement =
            root.children.firstOrNull { child ->
                checkpoint()
                child is XmlElement
            }
        if (information == null || firstElement !== information) {
            reject(NfeTargetRejection.MISPLACED_INVOICE_INFORMATION)
        }
        if (information.attribute("versao", checkpoint) != "4.00") {
            reject(NfeTargetRejection.INVALID_INFORMATION_VERSION)
        }
        val expectedId = "NFe$expectedAccessKey"
        if (information.attribute("Id", checkpoint) != expectedId) {
            reject(NfeTargetRejection.ACCESS_KEY_MISMATCH)
        }
        val declaredModel = information.onlyChild("ide", checkpoint)?.onlyChild("mod", checkpoint)
        val content = declaredModel?.run { children.singleOrNull() }
        if (content !is XmlText || content.value != expectedModel.wireCode) {
            reject(NfeTargetRejection.DOCUMENT_MODEL_MISMATCH)
        }
        return XmlSameDocumentReferenceTarget(
            referenceUri = "#$expectedId",
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = "infNFe"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = NAMESPACE, localName = "NFe"),
                ),
        )
    }

    fun isAccessKey(value: String, model: NfeDocumentModel): Boolean =
        isFiscalAccessKey(value, model.wireCode)

    private fun XmlElement.named(localName: String): Boolean =
        name.localName == localName && name.namespaceUri == NAMESPACE

    private fun XmlElement.onlyChild(localName: String, checkpoint: () -> Unit): XmlElement? {
        var found: XmlElement? = null
        for (node in children) {
            checkpoint()
            if (node is XmlElement && node.named(localName)) {
                if (found != null) return null
                found = node
            }
        }
        return found
    }

    private fun XmlElement.attribute(name: String, checkpoint: () -> Unit): String? =
        attributes
            .firstOrNull { attribute ->
                checkpoint()
                attribute.name.namespaceUri.isEmpty() && attribute.name.localName == name
            }
            ?.value

    private fun reject(reason: NfeTargetRejection): Nothing = throw NfeTargetException(reason)
}
