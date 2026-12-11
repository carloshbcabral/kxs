package kotlinxmlsigner.internal.saml

import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal fun responseSignatureIndex(tree: SignatureTree, children: List<XmlNodeKey>): Int =
    if (
        tree.matches(
            key = children.firstOrNull(),
            namespace = ASSERTION_NAMESPACE,
            localName = "Issuer",
        )
    ) {
        1
    } else {
        0
    }

internal fun checkResponseBody(tree: SignatureTree, children: List<XmlNodeKey>, start: Int) {
    val statusIndex =
        if (
            tree.matches(
                key = children.getOrNull(start),
                namespace = PROTOCOL_NAMESPACE,
                localName = "Extensions",
            )
        ) {
            start + 1
        } else {
            start
        }
    val status = children.getOrNull(statusIndex) ?: rejectSignature(SignatureRejection.STRUCTURE)
    tree.element(status, localName = "Status", namespace = PROTOCOL_NAMESPACE)
    val code = tree.elements(status).firstOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
    val element = tree.element(code, localName = "StatusCode", namespace = PROTOCOL_NAMESPACE)
    if (tree.samlAttribute(element, "Value").isNullOrBlank()) {
        rejectSignature(SignatureRejection.STRUCTURE)
    }
    for (index in (statusIndex + 1) until children.size) {
        val child = children[index]
        if (
            !tree.matches(key = child, namespace = ASSERTION_NAMESPACE, localName = "Assertion") &&
                !tree.matches(
                    key = child,
                    namespace = ASSERTION_NAMESPACE,
                    localName = "EncryptedAssertion",
                )
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }
}

private fun SignatureTree.matches(key: XmlNodeKey?, namespace: String, localName: String): Boolean {
    if (key == null) return false
    work.selectionVisit()
    val name = snapshot.element(key).name
    return name.namespaceUri == namespace && name.localName == localName
}
