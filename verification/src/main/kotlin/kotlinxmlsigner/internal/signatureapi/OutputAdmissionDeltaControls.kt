package kotlinxmlsigner.internal.signatureapi

import java.io.File
import java.security.Security
import kotlinx.coroutines.runBlocking

private const val OV_DELTA_MATRIX_SHA256: String =
    "57fcd3e1aa85cc1c1e4bb75b88a6168cc0fd054dcd52f40c4afff9280487d008"

private data class OutputAdmissionDeltaCase(
    val id: String,
    val recipe: String,
    val subject: String,
    val run: suspend (AdInputs, AdEvidence) -> Unit,
)

/** New three-case delta only, never a rerun of the eight proposed composite evidence reuses. */
internal object OutputAdmissionDeltaControls {
    @JvmStatic
    fun main(arguments: Array<String>) = runBlocking {
        require(arguments.size == 2) {
            "Expected existing input root and distinct supplement root."
        }
        val inputs =
            AdInputs(
                existing = File(arguments[0]).canonicalFile,
                supplement = File(arguments[1]).canonicalFile,
            )
        val before = Security.getProviders().toList()
        val cases =
            listOf(
                OutputAdmissionDeltaCase(
                    id = "OVD001",
                    recipe = "OV021",
                    subject = "REAL_ENGINE_AND_PUBLIC_VIEW",
                ) { data, evidence ->
                    ovSourceShadowView(data, evidence)
                },
                OutputAdmissionDeltaCase(
                    id = "OVD002",
                    recipe = "OV022",
                    subject = "REAL_ENGINE_AND_PUBLIC_VIEW",
                ) { data, evidence ->
                    ovIneffectiveReferenceList(data, evidence)
                },
                OutputAdmissionDeltaCase(
                    id = "OVD003",
                    recipe = "OV042",
                    subject = "INTERNAL_SELECTOR_COVERAGE_NO_CRYPTO",
                ) { _, _ ->
                    ovExactPartialReceiptSelection()
                },
            )
        check(cases.map { it.id } == listOf("OVD001", "OVD002", "OVD003"))
        val rows = ArrayList<String>()
        for ((index, case) in cases.withIndex()) {
            val evidence = AdEvidence()
            case.run(inputs, evidence)
            val expectedCalls = if (index < 2) 1 else 0
            check(
                evidence.realVerifyCalls == expectedCalls &&
                    evidence.realDigestCalls == expectedCalls,
            )
            rows.add(
                """{"id":"${case.id}","recipe":"${case.recipe}","subject":"${case.subject}","status":"PASS","observation":"MATCH","realEngineVerifyCalls":${evidence.realVerifyCalls},"realEngineDigestCalls":${evidence.realDigestCalls}}""",
            )
        }
        val after = Security.getProviders().toList()
        check(before.size == after.size && before.indices.all { before[it] === after[it] })
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"xml-output-view-admission-delta-v1","matrixSha256":"$OV_DELTA_MATRIX_SHA256","count":3,"originalOVCount":42,"reusedProposals":8,"reusesExecutedHere":false,"providersUnchanged":true,"OV034":"NOT_EXECUTED_ANDROID_MAIN","full144":"NEX","ART":"NEX","cases":[${rows.joinToString(",")}]}""",
        )
    }
}
