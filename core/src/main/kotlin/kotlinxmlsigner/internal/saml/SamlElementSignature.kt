package kotlinxmlsigner.internal.saml

import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val PROTOCOL_NAMESPACE: String = "urn:oasis:names:tc:SAML:2.0:protocol"

internal const val METADATA_NAMESPACE: String = "urn:oasis:names:tc:SAML:2.0:metadata"

internal enum class SamlSignatureElement(val localName: String, val namespace: String) {
    ASSERTION("Assertion", ASSERTION_NAMESPACE),
    RESPONSE("Response", PROTOCOL_NAMESPACE),
    METADATA_ENTITY("EntityDescriptor", METADATA_NAMESPACE),
    METADATA_GROUP("EntitiesDescriptor", METADATA_NAMESPACE),
}

/** Checks a direct profile signature and binds its only Reference to the same-snapshot owner. */
internal class SamlElementSignature(
    private val tree: SignatureTree,
    private val engine: SignatureVerificationEngine,
) {
    fun verify(
        owner: XmlNodeKey,
        kind: SamlSignatureElement,
        trust: SamlAssertionTrust,
    ): SamlVerifiedElement {
        val id = signedId(owner, kind)
        val signature = signatureChild(owner, kind)
        val profile =
            engine.verifyProfile(signature, trust.keys) { shape ->
                validateReference(shape, id)
            }
        val result = profile.result
        val authenticated = owner.takeIf { result.integrityState == SignatureCheckState.VALID }
        if (authenticated != null) {
            val selection = result.references.single().selection
            if (selection?.snapshot !== tree.snapshot || selection.targetKey != authenticated) {
                rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            }
        }
        return SamlVerifiedElement(
            authenticatedElement = authenticated,
            trustedKeyIndex = profile.signatureKeyIndex.takeIf { authenticated != null },
            result = result,
        )
    }

    private fun signedId(owner: XmlNodeKey, kind: SamlSignatureElement): String {
        val element = tree.element(owner, localName = kind.localName, namespace = kind.namespace)
        if (
            kind.namespace != METADATA_NAMESPACE && tree.samlAttribute(element, "Version") != "2.0"
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (
            kind == SamlSignatureElement.RESPONSE &&
                tree.samlAttribute(element, "IssueInstant").isNullOrBlank()
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (
            kind == SamlSignatureElement.METADATA_ENTITY &&
                tree.samlAttribute(element, "entityID").isNullOrBlank()
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        val id =
            tree.samlAttribute(element, "ID")
                ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        if (tree.snapshot.findId(id) != owner) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        return id
    }

    private fun signatureChild(owner: XmlNodeKey, kind: SamlSignatureElement): XmlNodeKey {
        val children = tree.elements(owner)
        val signatureIndex =
            when (kind) {
                SamlSignatureElement.ASSERTION -> {
                    val issuer =
                        children.firstOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
                    tree.element(issuer, localName = "Issuer", namespace = ASSERTION_NAMESPACE)
                    1
                }
                SamlSignatureElement.RESPONSE -> {
                    responseSignatureIndex(tree, children)
                }
                SamlSignatureElement.METADATA_ENTITY,
                SamlSignatureElement.METADATA_GROUP -> {
                    // The metadata schema places a direct signature before Extensions and members.
                    0
                }
            }
        val signature =
            children.getOrNull(signatureIndex)
                ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        if (!tree.isElement(signature, "Signature")) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        checkDirectSignature(children, signature, signatureIndex)
        if (kind == SamlSignatureElement.RESPONSE) {
            checkResponseBody(tree, children, signatureIndex + 1)
        } else if (kind == SamlSignatureElement.METADATA_GROUP) {
            checkMetadataGroupBody(tree, children)
        }
        return signature
    }

    private fun checkDirectSignature(
        children: List<XmlNodeKey>,
        signature: XmlNodeKey,
        signatureIndex: Int,
    ) {
        for (index in (signatureIndex + 1) until children.size) {
            if (tree.isElement(children[index], "Signature")) {
                rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            }
        }
        if (tree.elements(signature).any { child -> tree.isElement(child, "Object") }) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }

    private fun validateReference(shape: SignatureShape, id: String) {
        val reference =
            shape.references.singleOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
        if (reference.uri != "#$id") rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        if (reference.type == SignatureAlgorithms.MANIFEST) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
        val transforms = reference.transforms
        if (
            transforms.firstOrNull()?.algorithm != SignatureAlgorithms.ENVELOPED ||
                transforms.size > 2
        ) {
            rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
        }
        transforms.getOrNull(1)?.let { transform ->
            if (transform.algorithm !in samlReferenceCanonicalizations) {
                rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
        }
    }
}

internal fun SignatureTree.samlAttribute(element: XmlElement, localName: String): String? =
    element.attributes
        .firstOrNull { attribute ->
            work.selectionVisit()
            attribute.name.namespaceUri.isEmpty() && attribute.name.localName == localName
        }
        ?.value

private val samlReferenceCanonicalizations =
    setOf(SignatureAlgorithms.EXCLUSIVE, SignatureAlgorithms.EXCLUSIVE_COMMENTS)

internal data class SamlVerifiedElement(
    val authenticatedElement: XmlNodeKey?,
    val trustedKeyIndex: Int?,
    val result: SignatureEngineResult,
)
