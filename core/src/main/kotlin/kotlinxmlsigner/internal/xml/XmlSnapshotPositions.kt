package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.rejectReference

internal fun XmlSnapshot.children(key: XmlNodeKey, checkpoint: () -> Unit): List<XmlNodeKey> {
    val parent = record(key)
    val result = ArrayList<XmlNodeKey>()
    var ordinal = key.ordinal + 1
    while (ordinal < parent.subtreeEndExclusive) {
        checkpoint()
        val child = recordAtOrdinal(ordinal)
        result.add(child.key)
        ordinal = child.subtreeEndExclusive
    }
    workFrame?.tree(result.size)
    return snapshotList(result)
}

internal fun XmlSnapshot.elementAtPath(path: List<Int>, checkpoint: () -> Unit): XmlNodeKey {
    var result = rootKey
    for (ordinal in path) {
        checkpoint()
        if (ordinal < 0) rejectReference(XmlReferenceRejection.INVALID_KEY)
        result =
            children(result, checkpoint).firstOrNull { child ->
                child.kind == XmlSnapshotNodeKind.ELEMENT &&
                    record(child).childElementOrdinal == ordinal
            } ?: rejectReference(XmlReferenceRejection.INVALID_KEY)
    }
    return result
}

internal fun XmlSnapshot.path(key: XmlNodeKey, checkpoint: () -> Unit): List<Int> {
    element(key)
    val result = ArrayList<Int>()
    var current = record(key)
    while (current.parent != documentKey) {
        checkpoint()
        result.add(current.childElementOrdinal)
        current = record(checkNotNull(current.parent))
    }
    result.reverse()
    return snapshotList(result)
}
