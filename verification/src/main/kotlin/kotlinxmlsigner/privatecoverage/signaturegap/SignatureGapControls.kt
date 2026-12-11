package kotlinxmlsigner.privatecoverage.signaturegap

import java.io.PrintStream
import java.nio.file.Path
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

private const val GAP_MATRIX = "xml-dsig-dev14-security-append-guards-v1"
private const val GAP_MATRIX_SHA256 =
    "a7d7d589b1c52c3f5044c80269ed679eff2a87ce06122592aa2f7dafb752255b"
private const val INTERNAL_CONTRACT_CASES = 88

/** A private common runner; instrumentation is supplied by the caller and never changes cases. */
internal object SignatureGapControls {
    @JvmStatic
    fun main(args: Array<String>) {
        SignatureGapCli().run(args)
    }
}

/**
 * Dispatcher and output composition belongs only to the CLI; shared helpers borrow both choices.
 */
private class SignatureGapCli(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val output: PrintStream = System.out,
) {
    fun run(args: Array<String>) {
        require(args.size == 1)
        val result = runBlocking {
            runSignatureGapControls(
                inputRoot = Path.of(args.single()),
                workerDispatcher = workerDispatcher,
            )
        }
        output.println(result.json())
        check(result.rows.all { it.isPassed }) { "The shared security-boundary supplement failed." }
    }
}

internal suspend fun runSignatureGapControls(
    inputRoot: Path,
    workerDispatcher: CoroutineDispatcher,
): GapReport =
    withContext(workerDispatcher) {
        val context = currentCoroutineContext()
        val checkpoint: () -> Unit = { context.ensureActive() }
        checkpoint()
        val inputs = GapInputs(inputRoot)
        val suite = GapSuite(checkpoint)
        suite.base64Cases()
        suite.treeCases()
        suite.referenceCases()
        suite.transformCases()
        suite.canonicalizationCases()
        suite.canonicalCases(inputs)
        suite.cancellationCases(inputs)
        suite.appendLedgerCases(inputs)
        suite.appendIntegrityCases(inputs = inputs, workerDispatcher = workerDispatcher)
        suite.appendProfileCases()
        suite.appendBoundaryCases(workerDispatcher)
        suite.rsa8192Cases(inputs = inputs, workerDispatcher = workerDispatcher)
        val rows = suite.rows.toList()
        check(rows.map { it.id } == GAP_IDS)
        check(rows.take(INTERNAL_CONTRACT_CASES).all { it.subject == GapSubject.INTERNAL_CONTRACT })
        check(rows.drop(INTERNAL_CONTRACT_CASES).all { it.subject == GapSubject.PUBLIC_FACADE })
        checkpoint()
        GapReport(rows)
    }

internal class GapReport(val rows: List<GapRow>) {
    fun json(): String = buildString {
        append("""{"matrix":""").append('"').append(GAP_MATRIX).append('"')
        append(""","matrixSha256":""").append('"').append(GAP_MATRIX_SHA256).append('"')
        append(""","completed":true,"executionComplete":true,"allPassed":""")
        append(rows.all { it.isPassed })
        append(""","count":""").append(rows.size).append(""","cases":[""")
        rows.forEachIndexed { index, row ->
            if (index != 0) append(',')
            check(row.id.matches(Regex("SG[0-9]{3}")))
            append("""{"id":""").append('"').append(row.id).append('"')
            append(""","subject":""").append('"')
            append(
                when (row.subject) {
                    GapSubject.INTERNAL_CONTRACT -> "INTERNAL_CONTRACT"
                    GapSubject.PUBLIC_FACADE -> "PUBLIC_FACADE"
                },
            )
            append('"')
            append(""","status":""")
                .append('"')
                .append(if (row.isPassed) "PASS" else "FAIL")
                .append('"')
            append(""","observation":{"code":""")
                .append('"')
                .append(row.code)
                .append('"')
                .append("}}")
        }
        append("]}")
    }
}

private val GAP_IDS: List<String> =
    listOf(
        "SG001",
        "SG002",
        "SG003",
        "SG004",
        "SG005",
        "SG006",
        "SG007",
        "SG008",
        "SG009",
        "SG010",
        "SG011",
        "SG012",
        "SG013",
        "SG014",
        "SG015",
        "SG016",
        "SG017",
        "SG018",
        "SG019",
        "SG020",
        "SG021",
        "SG022",
        "SG023",
        "SG024",
        "SG025",
        "SG026",
        "SG027",
        "SG028",
        "SG029",
        "SG030",
        "SG031",
        "SG032",
        "SG033",
        "SG034",
        "SG035",
        "SG036",
        "SG037",
        "SG038",
        "SG039",
        "SG040",
        "SG041",
        "SG042",
        "SG043",
        "SG044",
        "SG045",
        "SG046",
        "SG047",
        "SG048",
        "SG053",
        "SG054",
        "SG055",
        "SG056",
        "SG057",
        "SG058",
        "SG059",
        "SG060",
        "SG061",
        "SG062",
        "SG063",
        "SG064",
        "SG065",
        "SG066",
        "SG067",
        "SG068",
        "SG069",
        "SG070",
        "SG071",
        "SG072",
        "SG073",
        "SG074",
        "SG075",
        "SG076",
        "SG077",
        "SG078",
        "SG079",
        "SG080",
        "SG081",
        "SG082",
        "SG083",
        "SG084",
        "SG085",
        "SG086",
        "SG087",
        "SG088",
        "SG089",
        "SG090",
        "SG091",
        "SG092",
        "SG049",
        "SG050",
        "SG051",
        "SG052",
    )
