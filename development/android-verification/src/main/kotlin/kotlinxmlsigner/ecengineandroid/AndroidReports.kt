package kotlinxmlsigner.ecengineandroid

import android.os.Bundle
import kotlinxmlsigner.privatefixtures.ecengine.runEcdsaEngineProbe
import kotlinxmlsigner.privatefixtures.ecformat.runEcdsaFormatProbe
import org.json.JSONObject

/** The original shared report is retained; only the Android-specific collector binds EI167. */
internal suspend fun collectAndroidReports(
    assets: AndroidAssets,
    binding: JSONObject,
    results: Bundle,
): Unit {
    val generated = AndroidGeneratedArtifacts()
    val engine = JSONObject(runEcdsaEngineProbe(assets::interop, generated::append))
    check(engine.getString("matrixSha256") == binding.getString("engineMatrixSha256"))
    check(
        engine.getInt(JSON_COUNT) == ENGINE_CASE_COUNT &&
            engine.getInt("passed") == ENGINE_SHARED_COUNT,
    )
    check(!engine.getBoolean(JSON_COMPLETED) && !engine.getBoolean(JSON_ALL_PASSED))
    val rows = engine.getJSONArray("cases")
    check(rows.length() == ENGINE_CASE_COUNT)
    val pending = rows.getJSONObject(ENGINE_SHARED_COUNT)
    check(pending.getString("id") == "EI167" && pending.getString("status") == "NEX")
    check(pending.getString("observation") == "REAL_ANDROID_KEYSTORE_REQUIRED")
    results.putString("sharedEngineReport", engine.toString())
    val keystore = AndroidKeystoreCases().run()
    check(keystore.getBoolean(JSON_COMPLETED) && keystore.getBoolean(JSON_ALL_PASSED))
    check(keystore.getInt(JSON_COUNT) == KEYSTORE_CASE_COUNT)
    results.putString("keystoreReport", keystore.toString())
    val android = JSONObject(engine.toString())
    android
        .put("schema", "ecdsa-engine-android-probe-v1")
        .put("passed", ENGINE_CASE_COUNT)
        .put("notExecuted", 0)
        .put(JSON_COMPLETED, true)
        .put(JSON_ALL_PASSED, true)
        .put("android", "ACTUAL_DEVICE_RECEIPT_REQUIRED")
        .put("platformCompletionRule", "EI167_REQUIRES_ALL_24_REAL_KEYSTORE_CONTROLS")
    android
        .getJSONArray("cases")
        .getJSONObject(ENGINE_SHARED_COUNT)
        .put("status", "PASS")
        .put("observation", "REAL_ANDROID_KEYSTORE_24_CONTROLS_PASSED")
    results.putString("engineReport", android.toString())
    val codec = JSONObject(runEcdsaFormatProbe(interopAssets = assets::interop))
    check(codec.getString("matrixSha256") == binding.getString("codecMatrixSha256"))
    check(
        codec.getInt(JSON_COUNT) == CODEC_CASE_COUNT &&
            codec.getBoolean(JSON_COMPLETED) &&
            codec.getBoolean(JSON_ALL_PASSED),
    )
    results.putString("codecReport", codec.toString())
    results.putString("generatedArtifacts", generated.finish().toString())
}

private const val ENGINE_CASE_COUNT: Int = 167
private const val ENGINE_SHARED_COUNT: Int = 166
private const val KEYSTORE_CASE_COUNT: Int = 24
private const val CODEC_CASE_COUNT: Int = 165
private const val JSON_COUNT: String = "count"
private const val JSON_COMPLETED: String = "completed"
private const val JSON_ALL_PASSED: String = "allPassed"
