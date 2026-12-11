package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Operation-local counters for snapshot construction. */
internal interface XmlSnapshotWork {
    val limits: XmlIdConstraints
    val checkpoint: () -> Unit
    val frame: XmlWorkFrame?

    fun selectionVisit()

    fun acceptedIdClaim()
}

/** One source owns its keys, records and ID claims across all metered and unmetered views. */
internal class XmlSnapshotSource(
    val document: XmlDocument,
    work: XmlSnapshotWork,
    recognizes: (XmlName) -> Boolean,
) {
    private val owner = Any()
    private val records =
        XmlSnapshotBuilder.index(
            document,
            owner,
            XmlTraversalWork(checkpoint = work::selectionVisit, frame = work.frame),
        )
    val ids: XmlIdIndex = XmlIdIndex.build(records, recognizes, work)

    init {
        work.checkpoint()
    }

    val rootKey: XmlNodeKey = records.first { it.key.kind == XmlSnapshotNodeKind.ELEMENT }.key
    val documentKey: XmlNodeKey
        get() = records.first().key

    val nodeCount: Int
        get() = records.size

    fun owns(key: XmlNodeKey): Boolean = key.belongsTo(owner)

    fun recordAtOrdinal(ordinal: Int): XmlSnapshotNode? = records.getOrNull(ordinal)
}
