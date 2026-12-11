package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement

/** Binds one standalone Assertion identifier and an issuer-owned insertion slot. */
internal class SamlAssertionCreation(private val work: XmlSelectionWork) {
    fun target(source: XmlSnapshot): EnvelopedCreationTarget =
        SamlCreationSupport(work)
            .target(
                source = source,
                rootName =
                    XmlExpandedName(
                        namespaceUri = SAML_CREATION_ASSERTION_NS,
                        localName = "Assertion",
                    ),
                slot = { root, _ -> issuerPosition(root) + 1 },
            )

    private fun issuerPosition(root: XmlElement): Int {
        var issuer = -1
        for ((index, child) in root.children.withIndex()) {
            work.selectionVisit()
            if (child is XmlElement) {
                val isIssuer =
                    isSamlElement(
                        child,
                        namespace = SAML_CREATION_ASSERTION_NS,
                        localName = "Issuer",
                    )
                if (issuer == -1) {
                    if (!isIssuer) {
                        rejectSignature(SignatureRejection.STRUCTURE)
                    }
                    issuer = index
                } else if (isIssuer) {
                    rejectSignature(SignatureRejection.STRUCTURE)
                }
            }
        }
        if (issuer == -1) rejectSignature(SignatureRejection.STRUCTURE)
        return issuer
    }
}
