package kotlinxmlsigner.internal.xml

import java.util.Collections
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

internal fun <T> snapshotList(values: Collection<T>): List<T> =
    Collections.unmodifiableList(ArrayList(values))

/** One immutable normalized source, with identities independent of serialization views. */
internal class XmlSnapshot
private constructor(
    source: XmlSnapshotSource,
    workFrame: XmlWorkFrame?,
) : XmlSnapshotView(source, workFrame) {
    /** Keeps node identities when the read view outlives verification. */
    val unmetered: XmlSnapshot
        get() = if (workFrame == null) this else XmlSnapshot(source, workFrame = null)

    override fun rejectForeignSnapshot(): Nothing =
        rejectReference(XmlReferenceRejection.FOREIGN_SNAPSHOT)

    override fun rejectInvalidKey(): Nothing = rejectReference(XmlReferenceRejection.INVALID_KEY)

    companion object {
        fun prepare(
            xml: String,
            idPolicy: XmlIdPolicy = XmlIdPolicy(),
            limits: XmlLimits = XmlLimits(),
            work: XmlSelectionWork,
        ): XmlSnapshot =
            fromDocument(
                document =
                    SecureXmlReader.read(
                        xml = xml,
                        limits = limits,
                        checkpoint = work.checkpoint,
                        frame = work.frame,
                    ),
                idPolicy = idPolicy,
                limits = limits,
                work = work,
            )

        fun fromDocument(
            document: XmlDocument,
            idPolicy: XmlIdPolicy = XmlIdPolicy(),
            limits: XmlLimits = XmlLimits(),
            work: XmlSelectionWork,
        ): XmlSnapshot {
            val source =
                XmlSnapshotSource.create(
                    document = document,
                    registry = idPolicy.registry,
                    limits = limits,
                    work = work,
                )
            return XmlSnapshot(source, work.frame).also {
                work.checkpoint()
            }
        }
    }
}
