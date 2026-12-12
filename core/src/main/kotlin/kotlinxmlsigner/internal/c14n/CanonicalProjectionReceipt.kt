package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotView

/** Frozen output observation; callers must additionally require the matching reference digest. */
internal class CanonicalProjectionReceipt(
    private val snapshot: XmlSnapshotView,
    private val target: XmlNodeKey,
    private val elements: Map<XmlNodeKey, CanonicalProjectedElement>,
    private val emittedNodes: Set<XmlNodeKey>,
) {
    val root: CanonicalProjectedElement?
        get() = elements[target]

    fun element(key: XmlNodeKey): CanonicalProjectedElement? {
        snapshot.element(key)
        return elements[key]
    }

    fun hasNode(key: XmlNodeKey): Boolean {
        snapshot.record(key)
        return key in emittedNodes
    }
}
