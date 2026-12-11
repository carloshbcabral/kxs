package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private val securityHeaderName = XmlExpandedName(namespaceUri = WSSE, localName = "Security")

/** Selects only direct application header blocks addressed to the selected recipient. */
internal class SoapRequiredHeaders(
    private val tree: SignatureTree,
    private val signedPart: (XmlNodeKey) -> SoapPart,
) {
    fun select(
        header: XmlNodeKey,
        soapNamespace: String,
        target: String?,
        names: List<XmlExpandedName>,
    ): Map<XmlExpandedName, SoapPart> {
        if (names.isEmpty()) return emptyMap()
        val required = names.toSet()
        if (required.size != names.size || required.any(::isReserved)) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        val selected = LinkedHashMap<XmlExpandedName, SoapPart>()
        for (node in tree.elements(header)) {
            tree.work.selectionVisit()
            val expanded = tree.snapshot.element(node).name
            val actual =
                XmlExpandedName(
                    namespaceUri = expanded.namespaceUri,
                    localName = expanded.localName,
                )
            if (actual !in required || soapRecipient(tree, node, soapNamespace) != target) continue
            if (selected.put(actual, signedPart(node)) != null) {
                rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            }
        }
        if (selected.size != required.size) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        return selected
    }

    private fun isReserved(name: XmlExpandedName): Boolean =
        name.namespaceUri.isEmpty() ||
            name.namespaceUri == SOAP_11 ||
            name.namespaceUri == SOAP_12 ||
            name == securityHeaderName
}
