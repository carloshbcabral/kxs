package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

/** Exact observed source lookup, using bounded scans without allocating sibling lists. */
internal class SignatureLocationLookup(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
) {
    fun signature(selection: XmlSignatureSelection): XmlNodeKey {
        val key =
            when (selection) {
                XmlSignatureSelection.Unique -> uniqueSignature()
                is XmlSignatureSelection.At -> find(selection.location)
            } ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        if (!isSignature(key)) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        return key
    }

    fun find(location: XmlElementLocation): XmlNodeKey? {
        work.selectionVisit()
        var key = snapshot.rootKey
        for (part in location.elementPath) {
            work.selectionVisit()
            key = child(key, part) ?: return null
        }
        return key.takeIf { matchesLocation(it, location) }
    }

    private fun matchesLocation(key: XmlNodeKey, location: XmlElementLocation): Boolean {
        if (!matches(snapshot.element(key).name, location.expectedName)) return false
        val parent = snapshot.record(key).parent
        val expectedParent = location.expectedParentName
        return if (parent == snapshot.documentKey) {
            expectedParent == null
        } else {
            parent != null &&
                expectedParent != null &&
                matches(snapshot.element(parent).name, expectedParent)
        }
    }

    private fun child(parent: XmlNodeKey, part: Int): XmlNodeKey? {
        var ordinal = parent.ordinal + 1
        val end = snapshot.record(parent).subtreeEndExclusive
        while (ordinal < end) {
            work.selectionVisit()
            val node = snapshot.recordAtOrdinal(ordinal)
            if (node.key.kind == XmlSnapshotNodeKind.ELEMENT && node.childElementOrdinal == part) {
                return node.key
            }
            ordinal = node.subtreeEndExclusive
        }
        return null
    }

    private fun uniqueSignature(): XmlNodeKey? {
        var result: XmlNodeKey? = null
        for (ordinal in 1 until snapshot.nodeCount) {
            work.selectionVisit()
            val record = snapshot.recordAtOrdinal(ordinal)
            if (record.node is XmlElement && isSignature(record.key)) {
                if (result != null) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
                result = record.key
            }
        }
        return result
    }

    private fun isSignature(key: XmlNodeKey): Boolean {
        work.selectionVisit()
        val name = snapshot.element(key).name
        return name.namespaceUri == SignatureAlgorithms.NAMESPACE && name.localName == "Signature"
    }

    private fun matches(actual: XmlName, expected: XmlExpandedName): Boolean {
        work.selectionVisit()
        return actual.namespaceUri == expected.namespaceUri &&
            actual.localName == expected.localName
    }
}
