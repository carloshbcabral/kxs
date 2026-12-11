package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

/**
 * Subtracts the containing Signature's source identities without modifying the snapshot or ID
 * index.
 *
 * This closed entry point accepts a Transform in a direct SignedInfo/Reference/Transforms context.
 * Manifest processing and the complete signature schema belong to the signature orchestrator. A
 * valid context outside the selected target is a no-op; another snapshot is always rejected.
 */
internal object EnvelopedSignatureTransform {
    private const val DSIG_NAMESPACE: String = "http://www.w3.org/2000/09/xmldsig#"
    private const val ALGORITHM: String = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

    fun apply(
        input: XmlNodeSelection,
        transformElement: XmlNodeKey,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        val snapshot = input.snapshot
        // Ownership must be checked before any apparent path or QName can confer authority.
        snapshot.record(transformElement)
        val transform =
            requireElement(
                snapshot = snapshot,
                key = transformElement,
                localName = "Transform",
                work = work,
            )
        val algorithm =
            transform.attributes.singleOrNull { attribute ->
                work.checkpoint()
                attribute.name.namespaceUri.isEmpty() && attribute.name.localName == "Algorithm"
            }
        if (algorithm?.value != ALGORITHM) invalidContext()

        val signature =
            containingSignature(
                snapshot = snapshot,
                transformElement = transformElement,
                work = work,
            )
        return input.withoutSubtree(signature, work)
    }

    private fun containingSignature(
        snapshot: XmlSnapshot,
        transformElement: XmlNodeKey,
        work: XmlSelectionWork,
    ): XmlNodeKey {
        val transforms =
            requireParent(
                snapshot = snapshot,
                child = transformElement,
                localName = "Transforms",
                work = work,
            )
        val reference =
            requireParent(
                snapshot = snapshot,
                child = transforms,
                localName = "Reference",
                work = work,
            )
        val signedInfo =
            requireParent(
                snapshot = snapshot,
                child = reference,
                localName = "SignedInfo",
                work = work,
            )
        return requireParent(
            snapshot = snapshot,
            child = signedInfo,
            localName = "Signature",
            work = work,
        )
    }

    private fun requireParent(
        snapshot: XmlSnapshot,
        child: XmlNodeKey,
        localName: String,
        work: XmlSelectionWork,
    ): XmlNodeKey {
        work.selectionVisit()
        val parent = snapshot.record(child).parent ?: invalidContext()
        requireElement(snapshot = snapshot, key = parent, localName = localName, work = work)
        return parent
    }

    private fun requireElement(
        snapshot: XmlSnapshot,
        key: XmlNodeKey,
        localName: String,
        work: XmlSelectionWork,
    ): XmlElement {
        work.selectionVisit()
        val node = snapshot.record(key).node
        if (
            node !is XmlElement ||
                node.name.namespaceUri != DSIG_NAMESPACE ||
                node.name.localName != localName
        ) {
            invalidContext()
        }
        return node
    }

    private fun invalidContext(): Nothing =
        rejectReference(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)
}
