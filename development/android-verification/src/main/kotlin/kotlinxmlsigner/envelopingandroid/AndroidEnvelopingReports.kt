package kotlinxmlsigner.envelopingandroid

import android.os.Bundle
import android.os.Looper
import java.security.KeyPair
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCreatedEnvelopingSignature
import kotlinxmlsigner.XmlEnvelopingSignatureOptions
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.creationandroid.KeystoreFixtureMainDispatcher
import kotlinxmlsigner.creationandroid.KeystoreFixtureWorkerCounter
import kotlinxmlsigner.privatefixtures.enveloping.EnvelopingCases
import kotlinxmlsigner.privatefixtures.enveloping.EnvelopingFixture
import kotlinxmlsigner.privatefixtures.enveloping.OBJECT_ID
import kotlinxmlsigner.privatefixtures.enveloping.requirement
import org.json.JSONArray
import org.json.JSONObject

/** Same shared cases and keys; Main observations and the observed worker check are explicit. */
internal suspend fun collectEnvelopingReports(
    assets: AndroidEnvelopingAssets,
    binding: JSONObject,
    results: Bundle,
    opaqueKey: KeyPair,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): Unit {
    val expected = expectedObservations(assets)
    val keys = AndroidEnvelopingKeys(assets)
    val captures = AndroidEnvelopingCaptures()
    val records = linkedMapOf<String, String>()
    val fixture =
        EnvelopingFixture(
            keys = keys::pair,
            asset = assets::text,
            record = { id, observation ->
                check(isMain())
                check(records.put(id, observation) == null && expected[id] == observation)
            },
            capture = captures::append,
        )
    withContext(KeystoreFixtureMainDispatcher()) {
        check(isMain())
        EnvelopingCases.run(fixture, keystoreKey = { opaqueKey })
        check(isMain())
        observedWorker(fixture, opaqueKey, workerDispatcher)
        check(isMain())
    }
    check(records.keys == expected.keys && records.size == CASES)
    results.putString("envelopingReport", sharedReport(records, binding).toString())
    results.putString("mainReport", mainReport().toString())
    results.putString("generatedArtifacts", captures.finish().toString())
}

private fun sharedReport(records: Map<String, String>, binding: JSONObject): JSONObject {
    val rows = JSONArray()
    for ((id, observation) in records) {
        rows.put(JSONObject().put("id", id).put("status", "PASS").put("observation", observation))
    }
    return JSONObject()
        .put("schema", "enveloping-actual-android-probe-v1")
        .put("completed", true)
        .put("allPassed", true)
        .put("count", CASES)
        .put("passed", CASES)
        .put("notExecuted", 0)
        .put("cases", rows)
        .put("trust", "NOT_ASSESSED")
        .put("profile", "NOT_ASSESSED")
        .put("releaseQualified", false)
        .put("keystoreRule", "EE092_REQUIRES_ACTUAL_OPAQUE_ANDROID_RSA2048")
        .put("hostObservationsSha256", binding.getString("hostObservationsSha256"))
        .put("classesJarSha256", binding.getString("classesJarSha256"))
        .put("sharedSourceManifestSha256", binding.getString("sharedSourceManifestSha256"))
}

private fun mainReport(): JSONObject =
    JSONObject()
        .put("completed", true)
        .put("allPassed", true)
        .put("sharedCaseContinuationsOnMain", CASES)
        .put("observedWorkerCalls", 2)
        .put("cancellationCases", JSONArray().put("EE087").put("EE088"))
        .put("scope", "ENTRY_RESUMPTION_AND_OBSERVED_DISPATCH_NOT_TRANSITIVE_PROVIDER_PURITY")

private suspend fun observedWorker(
    fixture: EnvelopingFixture,
    pair: KeyPair,
    workerDispatcher: CoroutineDispatcher,
): Unit {
    check(isMain())
    val worker = KeystoreFixtureWorkerCounter(workerDispatcher)
    val creator = XmlSignatureCreator(workerDispatcher = worker)
    val verifier = XmlSignatureVerifier(workerDispatcher = worker)
    val before = worker.executions.get()
    val created =
        creator.createEnveloping(
            xml = fixture.xml("b"),
            privateKey = pair.private,
            publicKey = pair.public,
            options = XmlEnvelopingSignatureOptions(OBJECT_ID),
            idPolicy = fixture.policy,
        )
    check(created is XmlCreatedEnvelopingSignature && worker.executions.get() > before && isMain())
    val afterCreation = worker.executions.get()
    val verified =
        verifier.verify(
            xml = created.xml,
            key = pair.public,
            requiredPayload = requirement("b"),
            idPolicy = fixture.policy,
        )
    check(verified is XmlSignatureChecked && worker.executions.get() > afterCreation && isMain())
    fixture.valid(verified)
}

private fun expectedObservations(assets: AndroidEnvelopingAssets): Map<String, String> {
    val records = linkedMapOf<String, String>()
    for (line in
        assets.text("enveloping/observations.tsv").lineSequence().filter { it.isNotEmpty() }) {
        val fields = line.split('\t')
        check(fields.size == 2 && records.put(fields[0], fields[1]) == null)
    }
    val ids = (1..CASES).map { "EE" + it.toString().padStart(3, '0') }.toSet()
    check(records.keys == ids && records["EE092"] == "NEX_ANDROID_KEYSTORE")
    records["EE092"] = "ANDROID_KEYSTORE_ENVELOPING_VALID"
    check(records.values.none { it.startsWith("NEX_") })
    return records
}

private fun isMain(): Boolean = Looper.myLooper() == Looper.getMainLooper()

private const val CASES: Int = 92
