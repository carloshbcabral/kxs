package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

/** Expected subtree closure is calculated through source parents, not the predicate's intervals. */
internal object XmlReferenceProbeMembership {
    fun assertClosure(
        session: XmlReferenceProbeSession,
        target: XmlNodeKey,
        areCommentsEligible: Boolean,
    ) {
        for (ordinal in 0 until session.snapshot.nodeCount) {
            session.work.checkpoint()
            val record = session.snapshot.recordAtOrdinal(ordinal)
            val isInside = insideByParents(session.snapshot, record.key, target)
            val isExpectedMember =
                isInside && (record.key.kind != XmlSnapshotNodeKind.COMMENT || areCommentsEligible)
            check(session.selection.contains(record.key, session.work) == isExpectedMember) {
                "Source-node membership differs from the reference closure."
            }
            if (record.node is XmlElement) assertAxes(session, record.key, isInside)
        }
    }

    fun assertDocumentPis(session: XmlReferenceProbeSession) {
        var count = 0
        for (ordinal in 0 until session.snapshot.nodeCount) {
            val record = session.snapshot.recordAtOrdinal(ordinal)
            if (record.node is XmlInstruction && record.parent == session.snapshot.documentKey) {
                check(session.selection.contains(record.key, session.work)) {
                    "A document-level processing instruction was excluded."
                }
                count++
            }
        }
        check(count > 0) { "The frozen PI assertion has no source instructions." }
    }

    private fun assertAxes(
        session: XmlReferenceProbeSession,
        element: XmlNodeKey,
        isInside: Boolean,
    ) {
        for (attribute in session.snapshot.element(element).attributes) {
            val key =
                XmlAttributeKey(
                    element = element,
                    namespaceUri = attribute.name.namespaceUri,
                    localName = attribute.name.localName,
                )
            check(session.selection.contains(key, session.work) == isInside) {
                "Source-attribute membership differs from the reference closure."
            }
        }
        for (binding in session.snapshot.namespaceAxis(element, session.work)) {
            check(session.selection.contains(binding.key, session.work) == isInside) {
                "Namespace-axis membership differs from the reference closure."
            }
        }
    }

    private fun insideByParents(
        snapshot: XmlSnapshot,
        node: XmlNodeKey,
        target: XmlNodeKey,
    ): Boolean {
        var current: XmlNodeKey? = node
        while (current != null) {
            if (current == target) return true
            current = snapshot.record(current).parent
        }
        return false
    }
}
