package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNode
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

/**
 * Checks every required original identity; derived canonical attribute values are not rewritten.
 */
internal class AdmissionSourceCoverage(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val witness: AdmissionReceiptWitness,
    private val payloadKey: XmlNodeKey,
    private val excludedOwner: XmlNodeKey?,
) {
    fun check(comments: XmlPayloadComments): Unit {
        val end = snapshot.record(payloadKey).subtreeEndExclusive
        var ordinal = payloadKey.ordinal
        while (ordinal < end) {
            work.selectionVisit()
            val record = snapshot.recordAtOrdinal(ordinal)
            ordinal =
                if (record.key == excludedOwner) {
                    record.subtreeEndExclusive
                } else {
                    checkRecord(record, comments)
                    ordinal + 1
                }
        }
    }

    private fun checkRecord(record: XmlSnapshotNode, comments: XmlPayloadComments): Unit {
        val isComment = record.key.kind == XmlSnapshotNodeKind.COMMENT
        if (isComment) {
            if (comments == XmlPayloadComments.EXCLUDE) return
            requireCommittedComments()
        }
        if (!witness.selection.contains(record.key, work) || !witness.receipt.hasNode(record.key)) {
            val reason =
                if (isComment) {
                    XmlPayloadCoverageRejection.COMMENTS_NOT_COMMITTED
                } else {
                    XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED
                }
            rejectPayloadCoverage(reason)
        }
        val element = record.node
        if (element is XmlElement) attributes(record.key, element)
    }

    private fun requireCommittedComments(): Unit {
        if (
            !witness.selection.areCommentsEligible || !witness.canonicalization.isIncludingComments
        ) {
            rejectPayloadCoverage(XmlPayloadCoverageRejection.COMMENTS_NOT_COMMITTED)
        }
    }

    private fun attributes(key: XmlNodeKey, source: XmlElement): Unit {
        val projected = witness.receipt.element(key) ?: invalidAdmissionTrace()
        val emitted = HashSet<XmlExpandedName>()
        for (attribute in projected.attributes) {
            work.selectionVisit()
            val name =
                XmlExpandedName(
                    namespaceUri = attribute.name.namespaceUri,
                    localName = attribute.name.localName,
                )
            if (!emitted.add(name)) invalidAdmissionTrace()
        }
        for (attribute in source.attributes) {
            work.selectionVisit()
            val name = attribute.name
            val atom =
                XmlAttributeKey(
                    element = key,
                    namespaceUri = name.namespaceUri,
                    localName = name.localName,
                )
            if (
                !witness.selection.contains(atom, work) ||
                    XmlExpandedName(
                        namespaceUri = name.namespaceUri,
                        localName = name.localName,
                    ) !in emitted
            ) {
                rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED)
            }
        }
    }
}
