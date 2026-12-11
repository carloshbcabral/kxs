package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Operation-local counters for snapshot construction. */
internal interface XmlSnapshotWork {
    val limits: XmlIdConstraints
    val checkpoint: () -> Unit
    val frame: XmlWorkFrame?

    fun wireCheckpoint()

    fun namespaceVisits(count: Int = 1)

    fun selectionVisit()

    fun acceptedIdClaim()
}

/** One source owns its keys, records and ID claims across all metered and unmetered views. */
internal class XmlSnapshotSource
private constructor(
    val document: XmlDocument,
    work: XmlSnapshotWork,
    registry: XmlIdRegistry,
) {
    private val owner = Any()
    private val records =
        XmlSnapshotBuilder.index(
            document,
            owner,
            XmlTraversalWork(checkpoint = work::selectionVisit, frame = work.frame),
        )
    val ids: XmlIdIndex = XmlIdIndex.build(records, registry, work)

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

    companion object {
        fun create(
            document: XmlDocument,
            registry: XmlIdRegistry,
            limits: XmlLimits,
            work: XmlSnapshotWork,
        ): XmlSnapshotSource {
            work.checkpoint()
            val normalized =
                XmlSnapshotNormalization.copy(
                    document = document,
                    registry = registry,
                    limits = limits,
                    work = work,
                )
            if (normalized.children.count { it is XmlElement } != 1) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            return XmlSnapshotSource(normalized, work, registry)
        }
    }
}
