package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.saml.METADATA_NAMESPACE
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement

/** Places the signature before Extensions and descriptors in a standalone metadata document. */
internal class SamlMetadataCreation(private val work: XmlSelectionWork) {
    private val support = SamlCreationSupport(work)

    fun target(source: XmlSnapshot): EnvelopedCreationTarget {
        val name = source.element(source.rootKey).name
        if (name.namespaceUri != METADATA_NAMESPACE || name.localName !in metadataDescriptors) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        return support.target(
            source = source,
            rootName =
                XmlExpandedName(namespaceUri = METADATA_NAMESPACE, localName = name.localName),
            slot = ::signatureSlot,
        )
    }

    private fun signatureSlot(root: XmlElement, owner: XmlElement?): Int {
        checkRootAttributes(root)
        val elements =
            root.children
                .asSequence()
                .mapIndexedNotNull { index, child ->
                    work.selectionVisit()
                    if (child is XmlElement) IndexedValue(index, child) else null
                }
                .iterator()
        var member = elements.nextElement() ?: rejectSignature(SignatureRejection.STRUCTURE)
        val slot = member.index
        if (owner != null) {
            if (member.value !== owner) {
                rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
            }
            member = elements.nextElement() ?: rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (member.value.metadataName() == "Extensions") {
            member = elements.nextElement() ?: rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (root.name.localName == "EntitiesDescriptor") {
            checkGroupMembers(member.value, elements)
        } else if (member.value.metadataName() !in metadataRoles) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        return slot
    }

    private fun checkRootAttributes(root: XmlElement) {
        if (
            support.attribute(root, "validUntil").isNullOrBlank() &&
                support.attribute(root, "cacheDuration").isNullOrBlank()
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (
            root.name.localName == "EntityDescriptor" &&
                support.attribute(root, "entityID").isNullOrBlank()
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }
}

private fun checkGroupMembers(first: XmlElement, trailing: Iterator<IndexedValue<XmlElement>>) {
    if (first.metadataName() !in metadataDescriptors) rejectSignature(SignatureRejection.STRUCTURE)
    for ((_, child) in trailing) {
        if (child.metadataName() !in metadataDescriptors) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }
}

private fun XmlElement.metadataName(): String? =
    name.localName.takeIf {
        name.namespaceUri == METADATA_NAMESPACE
    }

private fun Iterator<IndexedValue<XmlElement>>.nextElement(): IndexedValue<XmlElement>? =
    if (hasNext()) next() else null

private val metadataDescriptors = setOf("EntityDescriptor", "EntitiesDescriptor")

private val metadataRoles =
    setOf(
        "RoleDescriptor",
        "IDPSSODescriptor",
        "SPSSODescriptor",
        "AuthnAuthorityDescriptor",
        "AttributeAuthorityDescriptor",
        "PDPDescriptor",
        "AffiliationDescriptor",
    )
