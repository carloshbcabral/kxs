package kotlinxmlsigner.internal.payload

import kotlinx.coroutines.runBlocking

private const val OUTPUT_VIEW_RECIPE_COUNT: Int = 42
private const val OUTPUT_VIEW_HOST_COUNT: Int = 30
private const val OUTPUT_VIEW_PENDING_ADMISSION_COUNT: Int = 11
private const val OUTPUT_VIEW_PENDING_COUNT: Int = 12
private const val OUTPUT_VIEW_WORKER_SUBCONTROLS: Int = 7
private const val OUTPUT_VIEW_ID_WIDTH: Int = 3
private val PENDING_OUTPUT_ADMISSION: Set<String> =
    setOf(
        "OV002",
        "OV006",
        "OV008",
        "OV009",
        "OV017",
        "OV019",
        "OV020",
        "OV021",
        "OV022",
        "OV041",
        "OV042",
    )

/** Executes only existing view/model paths; retains every original recipe and pending target. */
internal object OutputViewControls {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty()) { "Output view controls accept no arguments." }
        runBlocking { runOutputViewControls() }
    }
}

private fun executableOutputCases(): Map<String, suspend () -> Unit> =
    linkedMapOf(
        "OV001" to { ovClosedFailures() },
        "OV003" to { ovUnassessed() },
        "OV004" to { ovOwnedReferences() },
        "OV005" to { ovOwnedPrefixes() },
        "OV007" to { ovPayloadStateGuard() },
        "OV010" to { ovAttributeOrder() },
        "OV011" to { ovAttributeOrigins() },
        "OV012" to { ovBaseFixup() },
        "OV013" to { ovComments(isRequired = false) },
        "OV014" to { ovComments(isRequired = true) },
        "OV015" to { ovContentBoundaries() },
        "OV016" to { ovHiddenSegmentation() },
        "OV018" to { ovNoAxisFallback() },
        "OV023" to { ovNamespaceSeeds() },
        "OV024" to { ovUnmodifiableViews() },
        "OV025" to { ovActualAncestorContext() },
        "OV026" to { ovXmlIdContext() },
        "OV027" to { ovUnresolvedBaseFrames() },
        "OV028" to { ovObservedLocations() },
        "OV029" to { ovDeepObservedLocation() },
        "OV030" to { ovForeignElement() },
        "OV031" to { ovForeignAttribute() },
        "OV032" to { ovForeignText() },
        "OV033" to { ovForeignOtherTraces() },
        "OV035" to { ovQueryCancellation() },
        "OV036" to { ovFreshQueryBudget() },
        "OV037" to { ovConcurrentQueries() },
        "OV038" to { ovZeroAndOversizedWork() },
        "OV039" to { ovExactTextAndWorkLimits() },
        "OV040" to { ovNoProviderSideEffect() },
    )

internal suspend fun runOutputViewControls() {
    val cases = executableOutputCases()
    check(
        cases.size == OUTPUT_VIEW_HOST_COUNT &&
            PENDING_OUTPUT_ADMISSION.size == OUTPUT_VIEW_PENDING_ADMISSION_COUNT,
    )
    check(cases.keys.intersect(PENDING_OUTPUT_ADMISSION).isEmpty())
    val rows = ArrayList<String>()
    var passed = 0
    var pending = 0
    for (number in 1..OUTPUT_VIEW_RECIPE_COUNT) {
        val id = "OV${number.toString().padStart(length = OUTPUT_VIEW_ID_WIDTH, padChar = '0')}"
        val operation = cases[id]
        when {
            operation != null -> {
                operation()
                passed++
                rows.add("""{"id":"$id","status":"PASS","group":"HOST_EXECUTABLE"}""")
            }
            id in PENDING_OUTPUT_ADMISSION -> {
                pending++
                rows.add(
                    """{"id":"$id","status":"NOT_EXECUTED","group":"PENDING_ADMISSION_FACADE"}""",
                )
            }
            id == "OV034" -> {
                val subcontrols = ovHostWorkerSubcontrol()
                check(subcontrols == OUTPUT_VIEW_WORKER_SUBCONTROLS)
                pending++
                rows.add(
                    """{"id":"$id","status":"NOT_EXECUTED","group":"PENDING_ANDROID_MAIN","hostWorkerSubcontrols":7,"hostWorkerSubcontrolsPassed":true}""",
                )
            }
            else -> {
                error("An original output-view recipe was omitted.")
            }
        }
    }
    check(
        passed == OUTPUT_VIEW_HOST_COUNT &&
            pending == OUTPUT_VIEW_PENDING_COUNT &&
            rows.size == OUTPUT_VIEW_RECIPE_COUNT,
    )
    System.out.println(
        """{"completed":true,"executionComplete":false,"allPassed":false,"executableGroupPassed":true,"matrix":"xml-signature-output-view-v1","originalRecipesSha256":"eaf0be94e0f583382655f9a2c41b86972effed8a44ef67239340c36dc23ce98f","count":42,"hostPassed":$passed,"notExecuted":$pending,"cases":[${rows.joinToString(",")}]}""",
    )
}
