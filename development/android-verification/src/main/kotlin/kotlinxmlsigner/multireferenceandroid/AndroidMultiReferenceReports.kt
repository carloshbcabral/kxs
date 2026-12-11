package kotlinxmlsigner.multireferenceandroid

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import java.security.KeyPair
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinxmlsigner.privatefixtures.multireference.MultiCases
import kotlinxmlsigner.privatefixtures.multireference.MultiCounts
import kotlinxmlsigner.privatefixtures.multireference.MultiFixture
import kotlinxmlsigner.privatefixtures.multireference.MultiMainAdapter
import kotlinxmlsigner.privatefixtures.multireference.MultiPlan
import kotlinxmlsigner.privatefixtures.multireference.MultiRow
import kotlinxmlsigner.privatefixtures.multireference.MultiTotals
import org.json.JSONArray
import org.json.JSONObject

/** Runs the unchanged shared matrix on actual Android Main, using the ordinary worker pool. */
internal suspend fun collectMultiReferenceReports(
    assets: AndroidMultiReferenceAssets,
    binding: JSONObject,
    results: Bundle,
    opaqueKey: KeyPair,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): Unit {
    val expected = MultiReferenceExpectations(assets)
    val keys = MultiReferencePairedKeys(assets)
    val captures = AndroidMultiReferenceCaptures(keys)
    val main = MultiReferenceMain()
    val records = linkedMapOf<String, MultiRow>()
    val fixture =
        MultiFixture(
            keys = keys::pair,
            asset = assets::data,
            main = main,
            workerDispatcher = workerDispatcher,
            record = { row ->
                check(main.isMainThread())
                expected.assertExpected(row)
                check(records.put(row.id, row) == null)
            },
            capture = captures::append,
        )
    main.run { MultiCases.run(fixture = fixture, opaqueKey = { opaqueKey }) }
    val ordered = (MultiPlan.ids + "K01").map { checkNotNull(records[it]) }
    check(records.size == MultiTotals.ROWS_WITH_OPAQUE)
    val counts = fixture.counts()
    check(counts.creation == MultiTotals.ANDROID_CREATIONS)
    check(counts.verification == MultiTotals.ANDROID_VERIFICATIONS)
    check(counts.constructors == MultiTotals.CONSTRUCTORS)
    val report = sharedReport(ordered = ordered, binding = binding, counts = counts)
    val cancellation = ordered.single { it.id == "F04" }
    val worker = ordered.single { it.id == "F11" }
    results.putString("multireferenceReport", report.toString())
    results.putString(
        "mainReport",
        mainReport(
                rowCount = ordered.size,
                scope = main.scope,
                cancellation = cancellation,
                worker = worker,
            )
            .toString(),
    )
    results.putString("pairedKeyUsage", multiReferenceWire(keys.usage()).toString())
    results.putString("generatedArtifacts", captures.finish().toString())
}

private fun sharedReport(
    ordered: List<MultiRow>,
    binding: JSONObject,
    counts: MultiCounts,
): JSONObject {
    val report =
        JSONObject()
            .put("schema", "multireference-actual-android-probe-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("count", ordered.size)
            .put("passed", ordered.size)
            .put("notExecuted", 0)
            .put(CREATION_CALLS_FIELD, counts.creation)
            .put(VERIFICATION_CALLS_FIELD, counts.verification)
            .put("operations", counts.creation + counts.verification)
            .put("explicitConstructorChecks", counts.constructors)
            .put("trust", "NOT_ASSESSED")
            .put("profile", "NOT_ASSESSED")
            .put("releaseQualified", false)
            .put(
                "observations",
                multiReferenceWire(
                    ordered.joinToString("\n", postfix = "\n", transform = ::wireRow),
                ),
            )
    val rows = JSONArray()
    for (row in ordered) {
        rows.put(
            JSONObject()
                .put("id", row.id)
                .put("status", row.status)
                .put(CREATION_CALLS_FIELD, row.creationCalls)
                .put(VERIFICATION_CALLS_FIELD, row.verificationCalls)
                .put("constructorChecks", row.constructorChecks)
                .put("details", JSONArray(row.details)),
        )
    }
    report.put("cases", rows)
    for (name in
        listOf(
            "hostObservationsSha256",
            "classesJarSha256",
            "sharedSourceManifestSha256",
            "matrixSha256",
        )) {
        report.put(name, binding.getString(name))
    }
    return report
}

private fun mainReport(
    rowCount: Int,
    scope: String,
    cancellation: MultiRow,
    worker: MultiRow,
): JSONObject =
    JSONObject()
        .put("completed", true)
        .put("allPassed", true)
        .put("mainScope", scope)
        .put("sharedCaseContinuationsOnMain", rowCount)
        .put("privateCancellationWitness", JSONArray(cancellation.details))
        .put("publicWorkerWitness", JSONArray(worker.details))
        .put("scope", "ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY")

private class MultiReferenceExpectations(assets: AndroidMultiReferenceAssets) {
    private val matrix = JSONObject(assets.text("matrix.json"))
    private val host: Map<String, List<String>> =
        assets
            .text("host-observations.tsv")
            .lineSequence()
            .filter { it.isNotEmpty() }
            .map { it.split('\t') }
            .toList()
            .also { rows ->
                check(rows.map { it.first() } == MultiPlan.ids + "K01")
                check(rows.all { it.size == WIRE_FIELDS })
                check(
                    rows
                        .last()
                        .subList(fromIndex = WIRE_STATUS_INDEX, toIndex = WIRE_DETAILS_INDEX) ==
                        listOf("NOT_EXECUTED_PLATFORM_CAPABILITY", "0", "0", "0", "0"),
                )
            }
            .associateBy { it.first() }

    init {
        check(matrix.getString("schema") == "same-document-multireference-behavior-matrix-v1")
        val rows = matrix.getJSONArray("cases")
        check(rows.length() == MultiTotals.SHARED_CASES)
        for (index in MultiPlan.ids.indices) {
            val row = rows.getJSONObject(index)
            val id = MultiPlan.ids[index]
            val expected = MultiPlan.expected(id)
            check(row.getString("id") == id)
            check(row.getInt(CREATION_CALLS_FIELD) == expected.creation)
            check(row.getInt(VERIFICATION_CALLS_FIELD) == expected.verification)
            check(row.getInt("constructorChecks") == expected.constructors)
            val baseline = checkNotNull(host[id])
            check(
                baseline[WIRE_STATUS_INDEX] == "PASS" &&
                    baseline[WIRE_CREATION_INDEX].toInt() == expected.creation,
            )
            check(
                baseline[WIRE_VERIFICATION_INDEX].toInt() == expected.verification &&
                    baseline[WIRE_CONSTRUCTOR_INDEX].toInt() == expected.constructors,
            )
            check(
                baseline[WIRE_OPERATIONS_INDEX].toInt() ==
                    expected.creation + expected.verification,
            )
        }
    }

    fun assertExpected(row: MultiRow): Unit {
        check(row.status == "PASS")
        val expected = MultiPlan.expected(row.id)
        check(
            row.creationCalls == expected.creation &&
                row.verificationCalls == expected.verification,
        )
        check(row.constructorChecks == expected.constructors)
        when (row.id) {
            "K01" -> {
                check(
                    row.details ==
                        listOf(
                            "ANDROID_OPAQUE_KEY_CALLBACK=true",
                            "FIXTURE_ENCODING_UNAVAILABLE=true",
                            "PAYLOADS=MATCH,MATCH",
                            "KEY_ORIGIN_REQUIRES_ANDROID_ADAPTER_EVIDENCE",
                        ),
                )
            }
            "F04" -> {
                check(
                    row.details ==
                        listOf(
                            "ENTRY_MAIN=true",
                            "PRIVATE_METADATA_WORKER=true",
                            "RESUMED_MAIN=true",
                            "PRIVATE_READS=1",
                            "EXPORT_READS=0",
                            "SAME_CANCELLATION=true",
                        ),
                )
            }
            "F11" -> {
                check(row.details.size == MAIN_FIELDS)
                check(
                    row.details.take(MAIN_PREFIX_FIELDS) ==
                        listOf("ANDROID_MAIN", "ENTRY_MAIN=true", "RESUMED_MAIN=true"),
                )
                check(row.details[PUBLIC_READS_INDEX].matches(Regex("PUBLIC_READS=[1-9][0-9]*")))
                check(row.details[PAYLOAD_READ_INDEX] == "PAYLOAD_READ_DISPATCHED=true")
            }
            else -> {
                check(
                    row.details.joinToString("|") == checkNotNull(host[row.id])[WIRE_DETAILS_INDEX],
                )
            }
        }
    }
}

private class MultiReferenceMain : MultiMainAdapter {
    private val dispatcher = MultiReferenceMainDispatcher()
    override val scope: String = "ANDROID_MAIN"

    override suspend fun <T> run(operation: suspend () -> T): T =
        withContext(dispatcher) {
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Looper.myLooper() == Looper.getMainLooper()
}

private class MultiReferenceMainDispatcher : CoroutineDispatcher() {
    private val handler = Handler(Looper.getMainLooper())

    override fun isDispatchNeeded(context: CoroutineContext): Boolean =
        Looper.myLooper() != Looper.getMainLooper()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        check(handler.post(block))
    }
}

private fun wireRow(row: MultiRow): String {
    check(row.details.none { it.any { character -> character in "|\t\r\n" } })
    return listOf(
            row.id,
            row.status,
            row.creationCalls.toString(),
            row.verificationCalls.toString(),
            row.constructorChecks.toString(),
            (row.creationCalls + row.verificationCalls).toString(),
            row.details.joinToString("|"),
        )
        .joinToString("\t")
}

private fun multiReferenceWire(text: String): JSONObject {
    val bytes = text.encodeToByteArray()
    return JSONObject()
        .put("encoding", "UTF8_BASE64")
        .put("bytes", bytes.size)
        .put("sha256", multiReferenceDigest(bytes))
        .put("base64", Base64.getEncoder().encodeToString(bytes))
}

private const val WIRE_FIELDS: Int = 7
private const val MAIN_FIELDS: Int = 5

private const val CREATION_CALLS_FIELD: String = "creationCalls"
private const val VERIFICATION_CALLS_FIELD: String = "verificationCalls"
private const val WIRE_STATUS_INDEX: Int = 1
private const val WIRE_CREATION_INDEX: Int = 2
private const val WIRE_VERIFICATION_INDEX: Int = 3
private const val WIRE_CONSTRUCTOR_INDEX: Int = 4
private const val WIRE_OPERATIONS_INDEX: Int = 5
private const val WIRE_DETAILS_INDEX: Int = 6
private const val MAIN_PREFIX_FIELDS: Int = 3
private const val PUBLIC_READS_INDEX: Int = 3
private const val PAYLOAD_READ_INDEX: Int = 4
