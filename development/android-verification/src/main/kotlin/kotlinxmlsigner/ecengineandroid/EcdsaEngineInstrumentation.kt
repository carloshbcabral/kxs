package kotlinxmlsigner.ecengineandroid

import android.app.Activity
import android.app.Instrumentation
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.os.Looper
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.Provider
import java.security.Security
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

/** Framework transport for the exact API30/37 debug/R8 device and APK identity conditions. */
public class EcdsaEngineInstrumentation : Instrumentation() {
    private var arguments: Bundle = Bundle()

    public override fun onCreate(arguments: Bundle?): Unit {
        super.onCreate(arguments)
        val supplied = checkNotNull(arguments)
        require(supplied.getString("suite") == "ecdsaEngine")
        this.arguments = Bundle(supplied)
        start()
    }

    public override fun onStart(): Unit {
        val results = Bundle()
        val before = providers()
        var isCompleted = false
        try {
            check(Looper.myLooper() != Looper.getMainLooper())
            results.putString("deviceReport", deviceReceipt().toString())
            val assets = AndroidAssets(targetContext)
            val binding = assets.verify(checkNotNull(arguments.getString("expectedBindingSha256")))
            runBlocking { collectAndroidReports(assets, binding, results) }
            isCompleted = true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: IOException) {
            recordFailure(results, failure)
        } catch (failure: GeneralSecurityException) {
            recordFailure(results, failure)
        } catch (failure: IllegalArgumentException) {
            recordFailure(results, failure)
        } catch (failure: IllegalStateException) {
            recordFailure(results, failure)
        }
        val isUnchanged = sameProviders(before, providers())
        results.putString(
            "providerReport",
            JSONObject()
                .put("completed", isCompleted)
                .put("allPassed", isUnchanged)
                .put("identityAndOrderUnchanged", isUnchanged)
                .toString(),
        )
        finish(
            if (isCompleted && isUnchanged) Activity.RESULT_OK else Activity.RESULT_CANCELED,
            results,
        )
    }

    private fun deviceReceipt(): JSONObject {
        val cell = checkNotNull(arguments.getString("cell"))
        require(cell in setOf("api30-debug", "api30-r8", "api37-debug", "api37-r8"))
        val expectedApi = if (cell.startsWith("api30")) API_30 else API_37
        check(Build.VERSION.SDK_INT == expectedApi)
        check(Build.SUPPORTED_ABIS.first() == "x86_64")
        val isDebuggable =
            targetContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        check(isDebuggable == cell.endsWith("debug"))
        val expected = checkNotNull(arguments.getString("expectedApkSha256"))
        require(expected.matches(Regex("[a-f0-9]{64}")))
        val actual = digest(File(targetContext.applicationInfo.sourceDir).readBytes())
        check(actual == expected)
        return JSONObject()
            .put("schema", "ecdsa-actual-android-device-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("cell", cell)
            .put("api", expectedApi)
            .put("abi", "x86_64")
            .put("debuggable", isDebuggable)
            .put("installedApkSha256", actual)
            .put("fingerprint", Build.FINGERPRINT)
    }

    private fun recordFailure(results: Bundle, failure: Exception): Unit {
        results.putString("operationalFailure", failure.javaClass.name)
        val frame = failure.stackTrace.firstOrNull { it.className.startsWith("kotlinxmlsigner.") }
        results.putString(
            "operationalFailureSource",
            frame?.let { "${it.fileName}:${it.lineNumber}" } ?: "UNAVAILABLE",
        )
    }
}

private data class ProviderIdentity(
    val instance: Provider,
    val name: String,
    val type: String,
    val info: String,
)

private fun providers(): List<ProviderIdentity> =
    Security.getProviders().map {
        ProviderIdentity(instance = it, name = it.name, type = it.javaClass.name, info = it.info)
    }

private fun sameProviders(before: List<ProviderIdentity>, after: List<ProviderIdentity>): Boolean =
    before.size == after.size &&
        before.indices.all { index ->
            val left = before[index]
            val right = after[index]
            left.instance === right.instance && sameMetadata(left, right)
        }

private fun sameMetadata(left: ProviderIdentity, right: ProviderIdentity): Boolean =
    left.name == right.name && left.type == right.type && left.info == right.info

private const val API_30: Int = 30
private const val API_37: Int = 37
