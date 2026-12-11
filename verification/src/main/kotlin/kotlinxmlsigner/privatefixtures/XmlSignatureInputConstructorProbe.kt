package kotlinxmlsigner.privatefixtures

private const val CONSTRUCTOR_MATRIX: String = "xml-signature-input-constructors-v1"
private const val CONSTRUCTOR_MATRIX_SHA: String =
    "4b0c38b8bf5cb8859fb442591b4a3d2840b98d7a8692e3d405b019ae165e32a2"
private const val CONSTRUCTOR_CASE_COUNT: Int = 45
private const val CONSTRUCTOR_ID_WIDTH: Int = 3

/** Private entry point; only fixed labels enter JSON, while failures retain actual diagnostics. */
public object XmlSignatureInputConstructorProbe {
    /** Runs the exact prepared constructor matrix and exits unsuccessfully on any failed check. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.isEmpty()) { "No arguments are supported." }
        val report = constructorReport()
        System.out.println(report.json())
        report.results.mapNotNull { it.error }.forEach { it.printStackTrace(System.err) }
        check(report.isAllPassed) { "Private input constructor controls failed." }
    }
}

/** Returns the complete private report without replacing unsuccessful checks with exceptions. */
public fun runInputConstructorProbe(): String = constructorReport().json()

private fun constructorReport(): ConstructorReport {
    val cases =
        inputNameCases() +
            inputPathCases() +
            inputRegistrationCases() +
            inputPayloadCases() +
            inputCopyCases() +
            inputPolicyCases() +
            inputReferenceNegativeCases() +
            inputSignatureNegativeCases() +
            inputReceiptNegativeCases()
    check(cases.size == CONSTRUCTOR_CASE_COUNT)
    check(
        cases.map { it.id } ==
            (1..CONSTRUCTOR_CASE_COUNT).map {
                "IC" + it.toString().padStart(length = CONSTRUCTOR_ID_WIDTH, padChar = '0')
            },
    )
    val controls = constructorRunnerControls()
    return ConstructorReport(cases.map { it.evaluate() }, controls)
}

internal class ConstructorReport(
    internal val results: List<ConstructorResult>,
    private val controls: List<Boolean>,
) {
    internal val isAllPassed: Boolean = results.all { it.error == null } && controls.all { it }

    internal fun json(): String {
        val controlRows =
            controls
                .mapIndexed { index, passed ->
                    val status = if (passed) "PASS" else "FAIL"
                    """{"id":"CC${index + 1}","status":"$status"}"""
                }
                .joinToString(",")
        val caseRows =
            results.joinToString(",") { result ->
                val status = if (result.error == null) "PASS" else "FAIL"
                val observation =
                    if (result.error == null) "MATCH" else "ASSERTION_OR_RUNTIME_FAILURE"
                """{"id":"${result.id}","status":"$status","observation":"$observation"}"""
            }
        return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$CONSTRUCTOR_MATRIX","matrixSha256":"$CONSTRUCTOR_MATRIX_SHA","count":$CONSTRUCTOR_CASE_COUNT,"runnerControls":[$controlRows],"cases":[$caseRows]}"""
    }
}
