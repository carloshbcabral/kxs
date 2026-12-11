package kotlinxmlsigner.verification.certificate

import java.io.File
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OfflineCertificatePathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed

private const val CASE_COUNT = 13
private const val BASE_MEMBER_COUNT = 27
private const val BASE_MEMBER_LIMIT = 32_768
private const val OVERSIZED_LEAF_BYTES = 16_385
private const val OVERSIZED_PATH_COUNT = 9
private val validOn = Instant.parse("2026-06-01T00:00:00Z")

internal object RunGenericOfflinePathCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2)
        val base =
            loadCorpus(
                root = File(arguments[0]).toPath().toAbsolutePath().normalize(),
                expectedManifest = arguments[1],
                memberCount = BASE_MEMBER_COUNT,
                memberLimit = BASE_MEMBER_LIMIT,
            )
        val assessor = OfflineCertificatePathAssessor()
        val leaf = base.getValue("N_TSA.der")
        val intermediate = base.getValue("N_INTER.der")
        val root = base.getValue("N_ROOT.der")
        val path = listOf(leaf, intermediate)
        val anchors = listOf(root)
        val rows =
            observeGenericOwnership(assessor = assessor, leaf = leaf, path = path, root = root)
                .toMutableList()
        rows += rejectionCases(leaf, intermediate, root).map { it.observe(assessor) }
        val cancelled =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                assessor.assess(
                    expectedLeafCertificateDer = leaf,
                    orderedPath = path,
                    explicitAnchors = anchors,
                    validationTime = validOn,
                )
                error("The cancelled assessment returned normally.")
            }
        cancelled.join()
        check(cancelled.isCancelled)
        rows += "P001.generic-cancelled\tCANCELLED"
        rows +=
            GenericOfflinePathCase(
                    id = "P001.generic-platform-date-underflow",
                    leaf = leaf,
                    path = path,
                    anchors = anchors,
                    date = Instant.fromEpochMilliseconds(Long.MIN_VALUE) - 1.nanoseconds,
                )
                .observe(assessor)
        rows += observeAnchorConstraints(assessor, leaf, base)
        System.out.println(orderedReport(rows, CASE_COUNT))
    }
}

private suspend fun observeAnchorConstraints(
    assessor: OfflineCertificatePathAssessor,
    leaf: ByteArray,
    corpus: Map<String, ByteArray>,
): List<String> =
    listOf(
            "end-entity" to "I_CA_FALSE.der",
            "key-cert-sign-absent" to "I_NO_KEY_CERT_SIGN.der",
        )
        .map { (label, name) ->
            GenericOfflinePathCase(
                    id = "P001.generic-explicit-anchor-$label",
                    leaf = leaf,
                    path = listOf(leaf),
                    anchors = listOf(corpus.getValue(name)),
                )
                .observe(assessor)
        }

private fun rejectionCases(
    leaf: ByteArray,
    intermediate: ByteArray,
    root: ByteArray,
): List<GenericOfflinePathCase> {
    val path = listOf(leaf, intermediate)
    val anchors = listOf(root)
    return listOf(
        GenericOfflinePathCase(
            id = "P001.generic-no-anchor",
            leaf = leaf,
            path = path,
            anchors = emptyList(),
        ),
        GenericOfflinePathCase(
            id = "P001.generic-leaf-as-anchor",
            leaf = leaf,
            path = path,
            anchors = listOf(leaf),
        ),
        GenericOfflinePathCase(
            id = "P001.generic-wrong-leaf",
            leaf = intermediate,
            path = path,
            anchors = anchors,
        ),
        GenericOfflinePathCase(
            id = "P001.generic-caller-date",
            leaf = leaf,
            path = path,
            anchors = anchors,
            date = Instant.parse("2031-01-01T00:00:00Z"),
        ),
        GenericOfflinePathCase(
            id = "P001.generic-empty-leaf",
            leaf = ByteArray(0),
            path = path,
            anchors = anchors,
            isLeafAdmitted = false,
        ),
        GenericOfflinePathCase(
            id = "P001.generic-oversized-leaf",
            leaf = ByteArray(OVERSIZED_LEAF_BYTES),
            path = path,
            anchors = anchors,
            isLeafAdmitted = false,
        ),
        GenericOfflinePathCase(
            id = "P001.generic-oversized-path",
            leaf = leaf,
            path = List(OVERSIZED_PATH_COUNT) { leaf },
            anchors = anchors,
        ),
    )
}

private suspend fun observeGenericOwnership(
    assessor: OfflineCertificatePathAssessor,
    leaf: ByteArray,
    path: List<ByteArray>,
    root: ByteArray,
): List<String> {
    val callerLeaf = leaf.copyOf()
    val callerAnchor = root.copyOf()
    val accepted =
        assessor.assess(
            expectedLeafCertificateDer = callerLeaf,
            orderedPath = path,
            explicitAnchors = listOf(callerAnchor),
            validationTime = validOn,
        )
    check(accepted.validationTime == validOn)
    check(accepted.revocation == OfflineUnassessed.NOT_ASSESSED)
    callerLeaf.fill(0)
    callerAnchor.fill(0)
    checkNotNull(accepted.expectedLeafCertificateDer).fill(0)
    checkNotNull(accepted.acceptedAnchorDer).fill(0)
    check(checkNotNull(accepted.expectedLeafCertificateDer).contentEquals(leaf))
    check(checkNotNull(accepted.acceptedAnchorDer).contentEquals(root))
    return listOf(
        "P001.generic-explicit-anchor\t" + accepted.path.name,
        "P001.generic-owned-evidence\tOWNED_EVIDENCE",
    )
}

private class GenericOfflinePathCase(
    private val id: String,
    private val leaf: ByteArray,
    private val path: List<ByteArray>,
    private val anchors: List<ByteArray>,
    private val date: Instant = validOn,
    private val isLeafAdmitted: Boolean = true,
) {
    suspend fun observe(assessor: OfflineCertificatePathAssessor): String {
        val result =
            assessor.assess(
                expectedLeafCertificateDer = leaf,
                orderedPath = path,
                explicitAnchors = anchors,
                validationTime = date,
            )
        check(result.validationTime == date && result.acceptedAnchorDer == null)
        val admittedLeaf = result.expectedLeafCertificateDer
        check(
            if (isLeafAdmitted) admittedLeaf?.contentEquals(leaf) == true else admittedLeaf == null,
        )
        return id + '\t' + result.path.name
    }
}
