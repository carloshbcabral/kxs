package kotlinxmlsigner.internal.c14n

import kotlinx.coroutines.runBlocking

private const val PROJECTION_CONTROL_COUNT: Int = 13
private const val PROJECTION_CANONICAL_MODES: Int = 6
private const val PROJECTION_ID_WIDTH: Int = 3
private const val PROJECTION_PAIRED_WRITES: Int = 23
private const val PROJECTION_COMPLETED_WRITES: Int = 39
private const val PROJECTION_ABORTED_WRITES: Int = 7
private const val PROJECTION_MATRIX_SHA256: String =
    "25742b3f850eaff7573623b0a07b53358d72e829893bdf34621c63d59bc3d274"

/** Private host controls; no public API, signature acceptance or ART qualification claim. */
internal object ProjectionControls {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty()) { "Projection controls accept no arguments." }
        runBlocking { runProjectionControls() }
    }
}

internal suspend fun runProjectionControls() {
    val cases = ArrayList<Pair<String, suspend () -> Unit>>()
    for (index in 0 until PROJECTION_CANONICAL_MODES) {
        cases.add(
            "P${(index + 1).toString().padStart(length = PROJECTION_ID_WIDTH, padChar = '0')}" to
                {
                    projectionMode(index)
                },
        )
    }
    cases.add("P007" to { projectionDerivedBase(isSameValue = false) })
    cases.add("P008" to { projectionPrunedSignature() })
    cases.add("P009" to { projectionOutputFailure() })
    cases.add("P010" to { projectionCancellation() })
    cases.add("P011" to { projectionUnusedNamespace() })
    cases.add("P012" to { projectionOmittedTarget() })
    cases.add("P013" to { projectionDerivedBase(isSameValue = true) })
    check(cases.size == PROJECTION_CONTROL_COUNT)
    val rows = ArrayList<String>()
    for ((index, case) in cases.withIndex()) {
        check(
            case.first ==
                "P${(index + 1).toString().padStart(length = PROJECTION_ID_WIDTH, padChar = '0')}",
        )
        case.second()
        rows.add("""{"id":"${case.first}","status":"PASS"}""")
    }
    check(
        ProjectionWriterCalls.observerOff == PROJECTION_PAIRED_WRITES &&
            ProjectionWriterCalls.observerOn == PROJECTION_PAIRED_WRITES,
    )
    check(
        ProjectionWriterCalls.completed == PROJECTION_COMPLETED_WRITES &&
            ProjectionWriterCalls.aborted == PROJECTION_ABORTED_WRITES,
    )
    System.out.println(
        """{"completed":true,"allPassed":true,"matrix":"canonical-output-projection-writer-assertions-v3","matrixSha256":"$PROJECTION_MATRIX_SHA256","count":$PROJECTION_CONTROL_COUNT,"pairedOperations":23,"observerOffCalls":${ProjectionWriterCalls.observerOff},"observerOnCalls":${ProjectionWriterCalls.observerOn},"completedWrites":${ProjectionWriterCalls.completed},"expectedAbortedWrites":${ProjectionWriterCalls.aborted},"metadataOff":"N/A_CAPABILITY_ABSENT","cases":[${rows.joinToString(",")}]}""",
    )
}
