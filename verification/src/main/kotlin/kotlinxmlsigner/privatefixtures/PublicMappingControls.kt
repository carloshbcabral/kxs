package kotlinxmlsigner.privatefixtures

private const val MAPPING_MATRIX: String = "signature-public-mapping-runtime-v1"
private const val MAPPING_MATRIX_SHA: String =
    "5c9d1963a87f88e40cc037cb698bb9a555f12d35d240d80e43aeb8856ac654d9"
private const val PRIMARY_COUNT: Int = 62
private const val SUPPLEMENT_COUNT: Int = 9
private const val MAPPING_ID_WIDTH: Int = 3
private const val MAPPING_FIRST_CONTROL: String = "first"
private const val MAPPING_SECOND_CONTROL: String = "second"

/** Private runner; only fixed IDs and observation labels are emitted in the machine report. */
public object PublicMappingControls {
    /** Executes the exact mapping, metadata and runner-integrity cases. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.isEmpty()) { "No arguments are supported." }
        val primary = primaryCases().map { it.evaluate() }
        val supplement = mappingMetadataCases().map { it.evaluate() }
        val controls = mappingRunnerControls()
        val isAllPassed =
            frameMatches(primary, expectedIds("MP", PRIMARY_COUNT)) &&
                frameMatches(supplement, expectedIds("MS", SUPPLEMENT_COUNT)) &&
                controls.all { it }
        System.out.println(
            mappingJson(
                primary = primary,
                supplement = supplement,
                controls = controls,
                isAllPassed = isAllPassed,
            ),
        )
        (primary + supplement).mapNotNull { it.error }.forEach { it.printStackTrace(System.err) }
        check(isAllPassed) { "Private public-mapping controls failed." }
    }
}

private fun primaryCases(): List<MappingCase> =
    mappingSignatureFirst() +
        mappingSignatureSecond() +
        mappingSignatureThird() +
        mappingReferenceReasons() +
        mappingReceiptReasons() +
        mappingStates() +
        mappingXmlFirst() +
        mappingXmlSecond()

private fun expectedIds(prefix: String, count: Int): List<String> =
    (1..count).map { prefix + it.toString().padStart(length = MAPPING_ID_WIDTH, padChar = '0') }

private fun frameMatches(results: List<MappingResult>, ids: List<String>): Boolean =
    results.map { it.id } == ids && results.all { it.error == null }

private fun mappingRunnerControls(): List<Boolean> {
    val valid =
        listOf(
            MappingResult(id = MAPPING_FIRST_CONTROL, error = null),
            MappingResult(id = MAPPING_SECOND_CONTROL, error = null),
        )
    val expected = listOf(MAPPING_FIRST_CONTROL, MAPPING_SECOND_CONTROL)
    return listOf(
        frameMatches(valid, expected),
        !frameMatches(valid.take(1), expected),
        !frameMatches(listOf(valid.first(), valid.first()), expected),
        !frameMatches(
            listOf(
                valid.first(),
                MappingResult(
                    id = MAPPING_SECOND_CONTROL,
                    error = IllegalStateException("Synthetic control."),
                ),
            ),
            expected,
        ),
        !frameMatches(valid.reversed(), expected),
    )
}

private fun mappingJson(
    primary: List<MappingResult>,
    supplement: List<MappingResult>,
    controls: List<Boolean>,
    isAllPassed: Boolean,
): String {
    val controlRows =
        controls
            .mapIndexed { index, value ->
                val status = if (value) "PASS" else "FAIL"
                """{"id":"MC${index + 1}","status":"$status"}"""
            }
            .joinToString(",")
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$MAPPING_MATRIX","matrixSha256":"$MAPPING_MATRIX_SHA","count":$PRIMARY_COUNT,"cases":[${resultsJson(primary)}],"supplementCount":$SUPPLEMENT_COUNT,"supplement":[${resultsJson(supplement)}],"runnerControls":[$controlRows],"fullMatrix144":"NEX","sixAdapters":"NEX","ART":"NEX","releaseQualified":false}"""
}

private fun resultsJson(results: List<MappingResult>): String =
    results.joinToString(",") { result ->
        val status = if (result.error == null) "PASS" else "FAIL"
        val observation = if (result.error == null) "MATCH" else "ASSERTION_OR_RUNTIME_FAILURE"
        """{"id":"${result.id}","status":"$status","observation":"$observation"}"""
    }
