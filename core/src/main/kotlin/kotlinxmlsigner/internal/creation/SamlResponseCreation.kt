package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement

/** Places a direct signature in the slot defined by the Response content model. */
internal class SamlResponseCreation(private val work: XmlSelectionWork) {
    private val support = SamlCreationSupport(work)

    fun target(source: XmlSnapshot): EnvelopedCreationTarget =
        support.target(
            source = source,
            rootName = XmlExpandedName(namespaceUri = PROTOCOL_NS, localName = "Response"),
            slot = ::signatureSlot,
        )

    private fun signatureSlot(root: XmlElement, owner: XmlElement?): Int {
        val cursor = elements(root)
        val first = cursor.nextElement() ?: rejectSignature(SignatureRejection.STRUCTURE)
        val hasIssuer =
            isSamlElement(first.value, namespace = SAML_CREATION_ASSERTION_NS, localName = "Issuer")
        val slot = if (hasIssuer) first.index + 1 else first.index
        var child = if (hasIssuer) cursor.nextElement() else first
        if (owner != null) {
            if (child?.value !== owner) {
                rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
            }
            child = cursor.nextElement()
        }
        if (isSamlElement(child?.value, namespace = PROTOCOL_NS, localName = "Extensions")) {
            child = cursor.nextElement()
        }
        val status = child?.value ?: rejectSignature(SignatureRejection.STRUCTURE)
        requireStatusCode(status)
        while (cursor.hasNext()) {
            val trailing = cursor.next().value
            if (
                !isSamlElement(
                    trailing,
                    namespace = SAML_CREATION_ASSERTION_NS,
                    localName = "Assertion",
                ) &&
                    !isSamlElement(
                        trailing,
                        namespace = SAML_CREATION_ASSERTION_NS,
                        localName = "EncryptedAssertion",
                    )
            ) {
                rejectSignature(SignatureRejection.STRUCTURE)
            }
        }
        return slot
    }

    private fun requireStatusCode(status: XmlElement) {
        if (!isSamlElement(status, namespace = PROTOCOL_NS, localName = "Status")) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        val code =
            elements(status).nextElement()?.value ?: rejectSignature(SignatureRejection.STRUCTURE)
        if (
            !isSamlElement(code, namespace = PROTOCOL_NS, localName = "StatusCode") ||
                support.attribute(code, "Value").isNullOrBlank()
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }

    private fun elements(root: XmlElement): Iterator<IndexedValue<XmlElement>> =
        root.children
            .asSequence()
            .mapIndexedNotNull { index, child ->
                work.selectionVisit()
                if (child is XmlElement) IndexedValue(index, child) else null
            }
            .iterator()

    private companion object {
        const val PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
    }
}

private fun Iterator<IndexedValue<XmlElement>>.nextElement(): IndexedValue<XmlElement>? =
    if (hasNext()) next() else null
