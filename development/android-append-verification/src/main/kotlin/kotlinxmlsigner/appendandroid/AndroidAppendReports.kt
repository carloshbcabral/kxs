package kotlinxmlsigner.appendandroid

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import java.security.KeyPair
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinxmlsigner.privatefixtures.multisignature.AppendCases
import kotlinxmlsigner.privatefixtures.multisignature.AppendCounts
import kotlinxmlsigner.privatefixtures.multisignature.AppendFixture
import kotlinxmlsigner.privatefixtures.multisignature.AppendMainAdapter
import kotlinxmlsigner.privatefixtures.multisignature.AppendPlan
import kotlinxmlsigner.privatefixtures.multisignature.AppendPlatform
import kotlinxmlsigner.privatefixtures.multisignature.AppendRow
import kotlinxmlsigner.privatefixtures.multisignature.AppendTotals
import org.json.JSONArray
import org.json.JSONObject

/** Runs the unchanged shared matrix on actual Android Main, using the ordinary worker pool. */
internal suspend fun collectAppendReports(
    assets: AndroidAppendAssets,
    binding: JSONObject,
    results: Bundle,
    opaqueKey: KeyPair,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): Unit {
    val expected = AppendExpectations(assets)
    val keys = AppendPairedKeys(assets)
    val captures = AndroidAppendCaptures(keys)
    val main = AppendMain()
    val records = linkedMapOf<String, AppendRow>()
    val fixture =
        AppendFixture(
            platform = AppendPlatform(keys = keys::pair, main = main, worker = workerDispatcher),
            asset = assets::data,
            record = { row ->
                check(main.isMainThread())
                expected.assertExpected(row)
                check(records.put(row.id, row) == null)
            },
            capture = captures::append,
        )
    main.run {
        AppendCases.runShared(fixture)
        AppendCases.opaque(fixture, opaqueKey)
    }
    val ordered = (AppendPlan.ids + "K01").map { checkNotNull(records[it]) }
    check(records.size == AppendTotals.ROWS)
    val counts = fixture.counts()
    check(counts.creation == AppendTotals.ANDROID_CREATIONS)
    check(counts.verification == AppendTotals.ANDROID_VERIFICATIONS)
    val report = sharedReport(ordered = ordered, binding = binding, counts = counts)
    val cancellation = ordered.single { it.id == "Q05" }
    val worker = ordered.single { it.id == "Q07" }
    results.putString("appendReport", report.toString())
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
    results.putString("pairedKeyUsage", appendWire(keys.usage()).toString())
    results.putString("generatedArtifacts", captures.finish().toString())
}

private fun sharedReport(
    ordered: List<AppendRow>,
    binding: JSONObject,
    counts: AppendCounts,
): JSONObject {
    val report =
        JSONObject()
            .put("schema", "append-actual-android-probe-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("count", ordered.size)
            .put("passed", ordered.size)
            .put("notExecuted", 0)
            .put(CREATION_CALLS_FIELD, counts.creation)
            .put(VERIFICATION_CALLS_FIELD, counts.verification)
            .put("operations", counts.creation + counts.verification)
            .put("explicitConstructorChecks", 0)
            .put("trust", "NOT_ASSESSED")
            .put("profile", "NOT_ASSESSED")
            .put("releaseQualified", false)
            .put(
                "observations",
                appendWire(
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
                .put("constructorChecks", 0)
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
    cancellation: AppendRow,
    worker: AppendRow,
): JSONObject =
    JSONObject()
        .put("completed", true)
        .put("allPassed", true)
        .put("mainScope", scope)
        .put("sharedCaseContinuationsOnMain", rowCount)
        .put("privateCancellationWitness", JSONArray(cancellation.details))
        .put("publicWorkerWitness", JSONArray(worker.details))
        .put("scope", "ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY")

private class AppendExpectations(assets: AndroidAppendAssets) {
    private val matrix = JSONObject(assets.text("matrix.json"))
    private val host: Map<String, List<String>> =
        assets
            .text("host-observations.tsv")
            .lineSequence()
            .filter { it.isNotEmpty() }
            .map { it.split('\t') }
            .toList()
            .also { rows ->
                check(rows.map { it.first() } == AppendPlan.ids + "K01")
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
        check(matrix.getString("schema") == "same-document-second-signature-shared-matrix-v1")
        val rows = matrix.getJSONArray("cases")
        check(rows.length() == AppendTotals.SHARED)
        for (index in AppendPlan.ids.indices) {
            val row = rows.getJSONObject(index)
            val id = AppendPlan.ids[index]
            val expected = AppendPlan.expected(id)
            check(row.getString("id") == id)
            check(row.getInt(CREATION_CALLS_FIELD) == expected.creation)
            check(row.getInt(VERIFICATION_CALLS_FIELD) == expected.verification)
            check(row.getInt("constructorChecks") == 0)
            val baseline = checkNotNull(host[id])
            check(
                baseline[WIRE_STATUS_INDEX] == "PASS" &&
                    baseline[WIRE_CREATION_INDEX].toInt() == expected.creation,
            )
            check(
                baseline[WIRE_VERIFICATION_INDEX].toInt() == expected.verification &&
                    baseline[WIRE_CONSTRUCTOR_INDEX].toInt() == 0,
            )
            check(
                baseline[WIRE_OPERATIONS_INDEX].toInt() ==
                    expected.creation + expected.verification,
            )
        }
    }

    fun assertExpected(row: AppendRow): Unit {
        check(row.status == "PASS")
        val expected = AppendPlan.expected(row.id)
        check(
            row.creationCalls == expected.creation &&
                row.verificationCalls == expected.verification,
        )
        check(expected.creation + expected.verification > 0)
        when (row.id) {
            "K01" -> {
                check(
                    row.details ==
                        listOf(
                            "OLD_PORTABLE_VALID=true",
                            "NEW_ANDROID_KEYSTORE_VALID=true",
                            "ALL_FOUR_REFERENCES_VALID=true",
                            "KEY_ORIGIN_REQUIRES_ACTUAL_PLATFORM_REPORT=true",
                        ),
                )
            }
            "Q05" -> {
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
            "Q07" -> {
                check(
                    row.details.size == MAIN_FIELDS &&
                        row.details.last() == "ORIGINAL_NATIVE_PRIVATE_HANDLE=true",
                )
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

private class AppendMain : AppendMainAdapter {
    private val dispatcher = AppendMainDispatcher()
    override val scope: String = "ANDROID_MAIN"

    override suspend fun <T> run(operation: suspend () -> T): T =
        withContext(dispatcher) {
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Looper.myLooper() == Looper.getMainLooper()
}

private class AppendMainDispatcher : CoroutineDispatcher() {
    private val handler = Handler(Looper.getMainLooper())

    override fun isDispatchNeeded(context: CoroutineContext): Boolean =
        Looper.myLooper() != Looper.getMainLooper()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        check(handler.post(block))
    }
}

private fun wireRow(row: AppendRow): String {
    check(row.details.none { it.any { character -> character in "|\t\r\n" } })
    return listOf(
            row.id,
            row.status,
            row.creationCalls.toString(),
            row.verificationCalls.toString(),
            "0",
            (row.creationCalls + row.verificationCalls).toString(),
            row.details.joinToString("|"),
        )
        .joinToString("\t")
}

private fun appendWire(text: String): JSONObject {
    val bytes = text.encodeToByteArray()
    return JSONObject()
        .put("encoding", "UTF8_BASE64")
        .put("bytes", bytes.size)
        .put("sha256", appendDigest(bytes))
        .put("base64", Base64.getEncoder().encodeToString(bytes))
}

private const val WIRE_FIELDS: Int = 7
private const val MAIN_FIELDS: Int = 6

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
