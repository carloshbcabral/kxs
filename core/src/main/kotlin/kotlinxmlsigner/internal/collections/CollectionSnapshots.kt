package kotlinxmlsigner.internal.collections

/** Own the collection storage while preserving encounter order and element identities. */
internal fun <T> snapshotList(values: Collection<T>): List<T> =
    buildList(values.size) { addAll(values) }

internal fun <T> snapshotSet(values: Collection<T>): Set<T> =
    buildSet(values.size) { addAll(values) }

internal fun <K, V> snapshotMap(entriesToCopy: Map<K, V>): Map<K, V> =
    buildMap(entriesToCopy.size) { putAll(entriesToCopy) }
