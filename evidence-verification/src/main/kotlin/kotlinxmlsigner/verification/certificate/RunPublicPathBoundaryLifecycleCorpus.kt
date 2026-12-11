package kotlinxmlsigner.verification.certificate

import java.nio.file.Path
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

private const val ARGUMENT_COUNT = 4
private const val BASE_HASH_INDEX = 3
private const val BOUNDARY_MEMBER_COUNT = 6
private const val BASE_MEMBER_COUNT = 27
private const val MEMBER_LIMIT = 16_384
private const val BASE_MEMBER_LIMIT = 32_768
private const val EXPECTED_ROWS = 22

internal object RunPublicPathBoundaryLifecycleCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val (boundary, base) = loadPairedPathCorpora(arguments, BOUNDARY_MEMBER_COUNT)
        val bounds =
            observePublicPathBounds(
                publicFiles = base,
                fractionResponse = boundary.getValue("H071.response"),
                fractionCertificate = boundary.getValue("H071.der"),
                wireCases = boundary,
            )
        val lifecycle =
            runOfflinePathLifecycleProbe(publicCorpus = base, worker = lifecycleHostWorker())
        System.out.println(
            orderedReport(
                bounds + lifecycle.lineSequence().filter(String::isNotEmpty).toList(),
                EXPECTED_ROWS,
            ),
        )
    }
}

internal fun loadPairedPathCorpora(
    arguments: Array<String>,
    memberCount: Int,
): Pair<Map<String, ByteArray>, Map<String, ByteArray>> {
    require(arguments.size == ARGUMENT_COUNT) {
        "Supply the boundary and base public corpus directories and their manifest digests."
    }
    val boundary =
        loadCorpus(
            root = Path.of(arguments[0]).toAbsolutePath().normalize(),
            expectedManifest = arguments[1],
            memberCount = memberCount,
            memberLimit = MEMBER_LIMIT,
        )
    val base =
        loadCorpus(
            root = Path.of(arguments[2]).toAbsolutePath().normalize(),
            expectedManifest = arguments[BASE_HASH_INDEX],
            memberCount = BASE_MEMBER_COUNT,
            memberLimit = BASE_MEMBER_LIMIT,
        )
    return boundary to base
}

internal fun orderedReport(rows: List<String>, expectedRows: Int): String {
    check(rows.size == expectedRows)
    val ids = mutableSetOf<String>()
    val cases =
        rows.joinToString(",") { row ->
            val fields = row.split('\t')
            check(fields.size == 2)
            val (id, observation) = fields
            check(id.matches(Regex("[A-Za-z0-9.-]+")) && ids.add(id))
            check(observation.matches(Regex("[A-Z][A-Z0-9_]+")))
            """{"id":"$id","status":"PASS","observation":"$observation"}"""
        }
    return """{"completed":true,"allExecutedPassed":true,"matrixComplete":false,"executedSubcases":${rows.size},"cases":[$cases]}"""
}

// The host test composition root selects the two-worker dispatcher used by the shared probe.
@Suppress("InjectDispatcher")
private fun lifecycleHostWorker(): CoroutineDispatcher = Dispatchers.Default.limitedParallelism(2)
