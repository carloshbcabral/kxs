package kotlinxmlsigner.privatefixtures.ecengine

import java.security.Security
import java.security.interfaces.ECPublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Executes the same finite behavior matrix; Android identity is established externally. */
public suspend fun runEcdsaEngineProbe(
    readAsset: (String) -> ByteArray,
    createdArtifact: (String, ByteArray) -> Unit,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): String =
    withContext(workerDispatcher) {
        val providers = Security.getProviders().toList()
        val observations = ArrayList<String>()
        val record: (String) -> Unit = { observation ->
            val id = "EI" + (observations.size + 1).toString().padStart(3, '0')
            observations.add("""{"id":"$id","status":"PASS","observation":"$observation"}""")
        }
        val publicCases = EnginePublicCases(record, createdArtifact)
        publicCases.run()
        val key = checkNotNull(publicCases.keys[256])
        val rejections = EngineRejectionCases(key, publicCases.baseXml, record)
        rejections.run()
        rejections.wrongPair()
        val lifecycle = EngineLifecycleCases(key, record)
        lifecycle.preflights()
        val metadata = EngineKeyCases(key.public as ECPublicKey, record)
        metadata.parameters()
        metadata.aborts()
        lifecycle.invalidNativeKey()
        lifecycle.rawAndDerLimits()
        lifecycle.lastCheckpoint()
        lifecycle.concurrent()
        lifecycle.cancelled()
        EngineInteropCases.run(readAsset, record)
        check(observations.size == HOST_PASS_CASES)
        observations.add(
            """{"id":"EI167","status":"NEX","observation":"REAL_ANDROID_KEYSTORE_REQUIRED"}""",
        )
        val after = Security.getProviders().toList()
        check(providers.size == after.size && providers.indices.all { providers[it] === after[it] })
        """{"schema":"ecdsa-engine-probe-v1","matrixSha256":"26ae7cffa031fe944362055bc877d28853686c7303c3539fe3943ec781339d90","count":167,"passed":166,"notExecuted":1,"completed":false,"allPassed":false,"providerIdentityAndOrderUnchanged":true,"independentInteropReferences":"NOT_ASSESSED","trust":"NOT_ASSESSED","android":"NOT_ASSESSED_BY_HOST","releaseQualified":false,"cases":[${observations.joinToString(",")}]}"""
    }
