package kotlinxmlsigner.verification.certificate

import kotlinxmlsigner.evidence.certificate.OfflinePathStatus

private const val COUNT_CAP = 8
private const val BYTE_CAP = 16_384
private const val AGGREGATE_CAP = 131_072

internal data class PublicPathBoundsCase(
    val id: String,
    val path: List<ByteArray>,
    val anchors: List<ByteArray>,
    val expected: OfflinePathStatus,
)

internal fun countAndSizeCases(leaf: ByteArray, root: ByteArray): List<PublicPathBoundsCase> {
    val path = listOf(leaf)
    val anchors = listOf(root)
    val atByteCap = root.copyOf(BYTE_CAP)
    val atAggregateCap = List(COUNT_CAP - 1) { atByteCap } + root.copyOf(BYTE_CAP - leaf.size)
    val overAggregateCap = atAggregateCap.dropLast(1) + root.copyOf(BYTE_CAP + 1 - leaf.size)
    check(leaf.size + atAggregateCap.sumOf { it.size } == AGGREGATE_CAP)
    check(leaf.size + overAggregateCap.sumOf { it.size } == AGGREGATE_CAP + 1)
    return listOf(
        PublicPathBoundsCase(
            id = "P048.path-count-8",
            path = List(COUNT_CAP) { leaf },
            anchors = anchors,
            expected = OfflinePathStatus.DUPLICATE_PATH_CERTIFICATE,
        ),
        PublicPathBoundsCase(
            id = "P048.path-count-9",
            path = List(COUNT_CAP + 1) { leaf },
            anchors = anchors,
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
        PublicPathBoundsCase(
            id = "P049.anchor-count-8",
            path = path,
            anchors = List(COUNT_CAP) { root },
            expected = OfflinePathStatus.DUPLICATE_ANCHOR,
        ),
        PublicPathBoundsCase(
            id = "P049.anchor-count-9",
            path = path,
            anchors = List(COUNT_CAP + 1) { root },
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
        PublicPathBoundsCase(
            id = "P050.certificate-16384",
            path = path,
            anchors = listOf(atByteCap),
            expected = OfflinePathStatus.INVALID_CERTIFICATE,
        ),
        PublicPathBoundsCase(
            id = "P050.certificate-16385",
            path = path,
            anchors = listOf(root.copyOf(BYTE_CAP + 1)),
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
        PublicPathBoundsCase(
            id = "P051.aggregate-131072",
            path = path,
            anchors = atAggregateCap,
            expected = OfflinePathStatus.DUPLICATE_ANCHOR,
        ),
        PublicPathBoundsCase(
            id = "P051.aggregate-131073",
            path = path,
            anchors = overAggregateCap,
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
    )
}
