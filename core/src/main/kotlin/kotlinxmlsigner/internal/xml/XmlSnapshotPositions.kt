package kotlinxmlsigner.internal.xml

internal fun XmlSnapshotView.children(key: XmlNodeKey, checkpoint: () -> Unit): List<XmlNodeKey> {
    val parent = record(key)
    return buildList {
        var ordinal = key.ordinal + 1
        while (ordinal < parent.subtreeEndExclusive) {
            checkpoint()
            val child = recordAtOrdinal(ordinal)
            add(child.key)
            ordinal = child.subtreeEndExclusive
        }
        workFrame?.tree(size)
    }
}

internal fun XmlSnapshotView.elementAtPath(path: List<Int>, checkpoint: () -> Unit): XmlNodeKey {
    var result = rootKey
    for (ordinal in path) {
        checkpoint()
        if (ordinal < 0) rejectInvalidKey()
        result =
            children(result, checkpoint).firstOrNull { child ->
                child.kind == XmlSnapshotNodeKind.ELEMENT &&
                    record(child).childElementOrdinal == ordinal
            } ?: rejectInvalidKey()
    }
    return result
}

internal fun XmlSnapshotView.path(key: XmlNodeKey, checkpoint: () -> Unit): List<Int> {
    element(key)
    return buildList {
        var current = record(key)
        while (current.parent != documentKey) {
            checkpoint()
            add(current.childElementOrdinal)
            current = record(checkNotNull(current.parent))
        }
        reverse()
    }
}
