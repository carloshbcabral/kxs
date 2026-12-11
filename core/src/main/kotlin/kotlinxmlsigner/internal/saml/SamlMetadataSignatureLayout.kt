package kotlinxmlsigner.internal.saml

import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal fun checkMetadataGroupBody(tree: SignatureTree, children: List<XmlNodeKey>) {
    val firstBody = children.getOrNull(1) ?: rejectSignature(SignatureRejection.STRUCTURE)
    val firstMember = if (tree.metadataLocalName(firstBody) == "Extensions") 2 else 1
    if (firstMember >= children.size) rejectSignature(SignatureRejection.STRUCTURE)
    for (index in firstMember until children.size) {
        when (tree.metadataLocalName(children[index])) {
            "EntityDescriptor",
            "EntitiesDescriptor" -> Unit
            else -> rejectSignature(SignatureRejection.STRUCTURE)
        }
    }
}

private fun SignatureTree.metadataLocalName(key: XmlNodeKey): String? {
    work.selectionVisit()
    val name = snapshot.element(key).name
    return name.localName.takeIf { name.namespaceUri == METADATA_NAMESPACE }
}
