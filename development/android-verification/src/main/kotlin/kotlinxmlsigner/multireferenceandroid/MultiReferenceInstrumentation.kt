package kotlinxmlsigner.multireferenceandroid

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

/** A separately selected no-friend Android entry point; the earlier ECDSA suite is unchanged. */
public class MultiReferenceInstrumentation : Instrumentation() {
    private var arguments: Bundle = Bundle()

    public override fun onCreate(arguments: Bundle?): Unit {
        super.onCreate(arguments)
        val supplied = checkNotNull(arguments)
        require(supplied.getString("suite") == "multireference")
        this.arguments = Bundle(supplied)
        start()
    }

    public override fun onStart(): Unit {
        val results = Bundle()
        val before = Security.getProviders().map { ProviderIdentity(it) }
        var isCompleted = false
        try {
            check(Looper.myLooper() != Looper.getMainLooper())
            results.putString("deviceReport", deviceReceipt().toString())
            val assets = AndroidMultiReferenceAssets(targetContext)
            val binding = assets.verify(checkNotNull(arguments.getString("expectedBindingSha256")))
            val origin =
                AndroidMultiReferenceKey()
                    .use { owned ->
                        runBlocking {
                            collectMultiReferenceReports(
                                assets = assets,
                                binding = binding,
                                results = results,
                                opaqueKey = owned.pair,
                            )
                        }
                        owned
                    }
                    .receipt()
            results.putString("opaqueKeyReport", origin.toString())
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
        val after = Security.getProviders().map { ProviderIdentity(it) }
        val isUnchanged =
            before.size == after.size && before.indices.all { before[it].same(after[it]) }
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
        val api = if (cell.startsWith("api30")) API_30 else API_37
        check(Build.VERSION.SDK_INT == api && Build.SUPPORTED_ABIS.first() == "x86_64")
        val isDebuggable =
            targetContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        check(isDebuggable == cell.endsWith("debug"))
        val expected = checkNotNull(arguments.getString("expectedApkSha256"))
        require(expected.matches(Regex("[a-f0-9]{64}")))
        val actual = multiReferenceDigest(File(targetContext.applicationInfo.sourceDir).readBytes())
        check(actual == expected)
        return JSONObject()
            .put("schema", "multireference-actual-android-device-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("cell", cell)
            .put("api", api)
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

private class ProviderIdentity(private val instance: Provider) {
    private val name = instance.name
    private val type = instance.javaClass.name
    private val info = instance.info

    fun same(other: ProviderIdentity): Boolean =
        instance === other.instance &&
            name == other.name &&
            type == other.type &&
            info == other.info
}

private const val API_30: Int = 30
private const val API_37: Int = 37
