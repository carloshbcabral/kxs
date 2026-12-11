package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.path

/** Closed sibling cohort and raw target topology, checked on every serialization snapshot. */
internal class AppendSignatureProfile(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
) {
    private val tree = SignatureTree(snapshot, work)

    fun cohort(selection: XmlSignatureSelection.At, expectedCount: Int): List<XmlNodeKey> {
        val found = ArrayList<XmlNodeKey>()
        for (ordinal in 1 until snapshot.nodeCount) {
            work.selectionVisit()
            val record = snapshot.recordAtOrdinal(ordinal)
            val element = record.node
            if (
                element is XmlElement &&
                    element.name.namespaceUri == SignatureAlgorithms.NAMESPACE &&
                    element.name.localName == "Signature"
            ) {
                if (record.parent != snapshot.rootKey) {
                    rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
                }
                found.add(record.key)
            }
        }
        val old = SignatureLocationLookup(snapshot, work).signature(selection)
        if (found.size != expectedCount || old !in found) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        return found
    }

    fun requireShape(shape: SignatureShape, signatures: List<XmlNodeKey>) {
        if (tree.elements(shape.signature).size != SIGNATURE_ELEMENT_COUNT) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        val canonicalizationNode = tree.elements(shape.signedInfo).first()
        if (shape.canonicalization.uri != SignatureAlgorithms.EXCLUSIVE) {
            rejectSignature(SignatureRejection.UNSUPPORTED_CANONICALIZATION)
        }
        requireNoParameters(canonicalizationNode)
        val previous = ArrayList<XmlNodeKey>()
        for (reference in shape.references) {
            work.selectionVisit()
            if (
                reference.parsed.form != XmlReferenceForm.SHORTHAND ||
                    reference.uri != "#" + reference.parsed.targetId ||
                    reference.type != null
            ) {
                rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
            }
            if (
                reference.transforms.size != 1 ||
                    reference.transforms.single().algorithm != SignatureAlgorithms.EXCLUSIVE
            ) {
                rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
            requireNoParameters(reference.transforms.single().element)
            val key =
                snapshot.findId(checkNotNull(reference.parsed.targetId))
                    ?: rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
            requireTarget(key, signatures)
            for (other in previous) {
                work.selectionVisit()
                if (overlaps(left = key, right = other)) {
                    rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
                }
            }
            previous.add(key)
        }
    }

    fun requireTarget(key: XmlNodeKey, signatures: List<XmlNodeKey>) {
        if (key == snapshot.rootKey) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        for (signature in signatures) {
            work.selectionVisit()
            if (overlaps(left = key, right = signature)) {
                rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
            }
        }
    }

    fun location(key: XmlNodeKey, maximumPathParts: Int): XmlElementLocation {
        val name = snapshot.element(key).name
        val parent = snapshot.record(key).parent
        val parentName =
            parent
                ?.takeIf { it != snapshot.documentKey }
                ?.let {
                    snapshot.element(it).name
                }
        return XmlElementLocation(
            elementPath = snapshot.path(key, work.checkpoint),
            expectedName =
                XmlExpandedName(namespaceUri = name.namespaceUri, localName = name.localName),
            expectedParentName =
                parentName?.let {
                    XmlExpandedName(namespaceUri = it.namespaceUri, localName = it.localName)
                },
            maximumPathParts = maximumPathParts,
        )
    }

    private fun overlaps(left: XmlNodeKey, right: XmlNodeKey): Boolean =
        left.ordinal in right.ordinal until snapshot.record(right).subtreeEndExclusive ||
            right.ordinal in left.ordinal until snapshot.record(left).subtreeEndExclusive

    private fun requireNoParameters(key: XmlNodeKey) {
        if (tree.elements(key).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
    }

    private companion object {
        const val SIGNATURE_ELEMENT_COUNT: Int = 2
    }
}
