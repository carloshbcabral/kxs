package kotlinxmlsigner.detachedandroid

import android.os.Bundle
import android.os.Looper
import java.security.KeyPair
import java.util.Base64
import kotlinx.coroutines.withContext
import kotlinxmlsigner.creationandroid.KeystoreFixtureMainDispatcher
import kotlinxmlsigner.privatefixtures.detached.DetachedCases
import kotlinxmlsigner.privatefixtures.detached.DetachedFixture
import kotlinxmlsigner.privatefixtures.detached.DetachedMainAdapter
import kotlinxmlsigner.privatefixtures.detached.DetachedRecord
import org.json.JSONArray
import org.json.JSONObject

/** Same 192 shared rows; every actual row continuation is observed on Android Main. */
internal suspend fun collectDetachedReports(
    assets: AndroidDetachedAssets,
    binding: JSONObject,
    results: Bundle,
    opaqueKey: KeyPair,
): Unit {
    val expected = AndroidDetachedExpectations(assets)
    val keys = AndroidDetachedKeys(assets)
    val captures = AndroidDetachedCaptures()
    val records = linkedMapOf<String, DetachedRecord>()
    val main = AndroidDetachedMain()
    val fixture =
        DetachedFixture(
            keys = keys::pair,
            asset = assets::data,
            main = main,
            record = { row ->
                check(main.isMainThread())
                expected.assertExpected(row)
                check(records.put(row.id, row) == null)
            },
            capture = captures::append,
        )
    main.run {
        check(main.isMainThread())
        DetachedCases.run(fixture = fixture, keystore = { opaqueKey })
        check(main.isMainThread())
    }
    val ordered =
        (1..CASES).map { checkNotNull(records["DD" + it.toString().padStart(ID_WIDTH, '0')]) }
    check(records.size == CASES)
    results.putString(
        "detachedReport",
        sharedReport(records = ordered, binding = binding).toString(),
    )
    results.putString("mainReport", mainReport(ordered).toString())
    results.putString("pairedKeyUsage", encodedWire(keys.usage()).toString())
    results.putString("generatedArtifacts", captures.finish().toString())
}

private fun sharedReport(records: List<DetachedRecord>, binding: JSONObject): JSONObject {
    val cases = JSONArray()
    for (row in records) {
        cases.put(
            JSONObject()
                .put("id", row.id)
                .put("status", "PASS")
                .put("observation", row.observation)
                .put("operations", row.operations)
                .put("resolverCalls", row.resolverCalls)
                .put("deliveries", row.deliveries)
                .put("details", JSONArray(row.details)),
        )
    }
    val tsv = records.joinToString("\n", postfix = "\n", transform = ::wireRow)
    return JSONObject()
        .put("schema", "detached-actual-android-probe-v1")
        .put("completed", true)
        .put("allPassed", true)
        .put("count", CASES)
        .put("passed", CASES)
        .put("notExecuted", 0)
        .put("cases", cases)
        .put("observations", encodedWire(tsv))
        .put("operations", records.sumOf { it.operations })
        .put("resolverCalls", records.sumOf { it.resolverCalls })
        .put("deliveries", records.sumOf { it.deliveries })
        .put("explicitConstructorChecks", explicitConstructorChecks(records))
        .put("trust", "NOT_ASSESSED")
        .put("profile", "NOT_ASSESSED")
        .put("releaseQualified", false)
        .put("keystoreRule", "DD192_REQUIRES_ACTUAL_OPAQUE_ANDROID_RSA2048")
        .put("hostObservationsSha256", binding.getString("hostObservationsSha256"))
        .put("classesJarSha256", binding.getString("classesJarSha256"))
        .put("sharedSourceManifestSha256", binding.getString("sharedSourceManifestSha256"))
        .put("matrixSha256", binding.getString("matrixSha256"))
}

private fun explicitConstructorChecks(records: List<DetachedRecord>): Int {
    val expected =
        listOf(
            "NEGATIVE_RESOURCE_STORAGE=IllegalArgumentException",
            "NEGATIVE_RESOURCE_DIGEST_WORK=IllegalArgumentException",
            "NEGATIVE_RESOURCE_RESOLVER_CALLS=IllegalArgumentException",
        )
    val actual = records.single { it.id == "DD170" }.details
    check(expected.all { value -> actual.count { it == value } == 1 })
    check(records.filter { it.id != "DD170" }.all { row -> row.details.none { it in expected } })
    return expected.size
}

private fun wireRow(row: DetachedRecord): String {
    check(row.observation.matches(Regex("[A-Z0-9_.]+")))
    check(
        row.details.none { value ->
            value.any { it == '\t' || it == '\r' || it == '\n' || it == '|' }
        },
    )
    return listOf(
            row.id,
            "PASS",
            row.observation,
            row.operations.toString(),
            row.resolverCalls.toString(),
            row.deliveries.toString(),
            row.details.joinToString("|"),
        )
        .joinToString("\t")
}

private fun encodedWire(text: String): JSONObject {
    val bytes = text.encodeToByteArray()
    return JSONObject()
        .put("encoding", "UTF8_BASE64")
        .put("bytes", bytes.size)
        .put("sha256", detachedDigest(bytes))
        .put("base64", Base64.getEncoder().encodeToString(bytes))
}

private fun mainReport(records: List<DetachedRecord>): JSONObject {
    val privateWorker = records.single { it.id == "DD185" }
    checkDetachedPrivateWorker(privateWorker.details)
    val worker = records.single { it.id == "DD190" }
    check(worker.details.last().matches(Regex("PUBLIC_READS=[1-9][0-9]*")))
    val cancelled = records.single { it.id == "DD191" }
    return JSONObject()
        .put("completed", true)
        .put("allPassed", true)
        .put("sharedCaseContinuationsOnMain", records.size)
        .put("mainScope", "ANDROID_MAIN")
        .put(
            "workerPrivateMetadataReads",
            privateWorker.details[PRIVATE_READS_DETAIL].substringAfter('=').toInt(),
        )
        .put("workerPublicMetadataReads", worker.details.last().substringAfter('=').toInt())
        .put("workerResolverCalls", worker.resolverCalls)
        .put("cancelledResolverCalls", cancelled.resolverCalls)
        .put("cancelledResolverDeliveries", cancelled.deliveries)
        .put(
            "cancellationCases",
            JSONArray(listOf("DD181", "DD182", "DD183", "DD184", "DD185", "DD186", "DD191")),
        )
        .put("scope", "ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY")
}

private class AndroidDetachedMain : DetachedMainAdapter {
    private val dispatcher = KeystoreFixtureMainDispatcher()
    override val scope: String = "ANDROID_MAIN"

    override suspend fun run(operation: suspend () -> Unit): Unit =
        withContext(dispatcher) {
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Looper.myLooper() == Looper.getMainLooper()
}

private const val PRIVATE_READS_DETAIL: Int = 3
private const val CASES: Int = 192
private const val ID_WIDTH: Int = 3
