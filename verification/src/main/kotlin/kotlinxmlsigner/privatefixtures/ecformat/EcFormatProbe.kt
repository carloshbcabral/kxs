package kotlinxmlsigner.privatefixtures.ecformat

import java.security.Security
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Runs one fixed shared codec matrix. Device/collector identity is supplied by external receipts.
 */
public suspend fun runEcdsaFormatProbe(
    interopAssets: ((String) -> ByteArray)? = null,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): String =
    withContext(workerDispatcher) {
        val before = Security.getProviders().toList()
        EcCodecTools.checkIndependentOrders()
        val rows = ArrayList<String>()
        var passed = 0
        var pending = 0
        for (recipe in ecRecipes) {
            currentCoroutineContext().ensureActive()
            val missing = ecMissing(recipe = recipe, isInteropReady = interopAssets != null)
            if (missing != null) {
                pending++
                rows.add("""{"id":"${recipe.id}","status":"NEX","observation":"$missing"}""")
            } else {
                if (recipe.operation == EcOperation.XML_INTEROP) {
                    interopAssets?.let { source ->
                        EcInteropCases.run(recipe = recipe, readAsset = source)
                    } ?: error("A required interop reader is absent.")
                } else {
                    ecExecute(recipe)
                }
                passed++
                rows.add("""{"id":"${recipe.id}","status":"PASS","observation":"MATCH"}""")
            }
        }
        val after = Security.getProviders().toList()
        check(before.size == after.size && before.indices.all { before[it] === after[it] })
        check(passed + pending == EC_CASE_COUNT)
        val isComplete = pending == 0
        """{"completed":$isComplete,"allPassed":$isComplete,"matrix":"ecdsa-format-integration-v3","matrixSha256":"70cf954952d4d1058c54e3bd1d7637427a29e375561e0731f161b8851e99a7a5","count":$EC_CASE_COUNT,"passed":$passed,"notExecuted":$pending,"providerIdentityAndOrderUnchanged":true,"productJcaAdapterQualified":false,"references":"NOT_ASSESSED","trust":"NOT_ASSESSED","cases":[${rows.joinToString(",")}]}"""
    }

private fun ecMissing(recipe: EcRecipe, isInteropReady: Boolean): String? =
    when (recipe.operation) {
        EcOperation.XML_INTEROP -> {
            if (isInteropReady) {
                null
            } else {
                "INDEPENDENT_SIGNATUREVALUE_RECEIPTS_PENDING"
            }
        }
        EcOperation.PROVIDER_MAPPING -> {
            null
        }
        EcOperation.PAIR,
        EcOperation.INVALID_PAIR,
        EcOperation.RAW_LENGTH,
        EcOperation.DER_OVERSIZE_MAGNITUDE,
        EcOperation.BUDGET,
        EcOperation.INPUT_SNAPSHOT,
        EcOperation.OUTPUT_OWNERSHIP,
        EcOperation.DER_BLOB,
        EcOperation.CHECKPOINT,
        EcOperation.NATIVE_GUARD,
        EcOperation.LIMIT_CONSTRUCTOR,
        EcOperation.ZERO_LIMIT,
        EcOperation.JCA,
        EcOperation.JCA_LOOKUP_ERROR,
        EcOperation.JCA_INVALID_KEY -> {
            null
        }
    }

private fun ecExecute(recipe: EcRecipe): Unit {
    when (recipe.operation) {
        EcOperation.PAIR,
        EcOperation.INVALID_PAIR,
        EcOperation.RAW_LENGTH,
        EcOperation.DER_BLOB,
        EcOperation.DER_OVERSIZE_MAGNITUDE,
        EcOperation.BUDGET,
        EcOperation.INPUT_SNAPSHOT,
        EcOperation.OUTPUT_OWNERSHIP -> EcCodecCases.run(recipe)
        EcOperation.CHECKPOINT,
        EcOperation.NATIVE_GUARD,
        EcOperation.LIMIT_CONSTRUCTOR,
        EcOperation.ZERO_LIMIT -> EcAbortCases.run(recipe)
        EcOperation.JCA,
        EcOperation.JCA_LOOKUP_ERROR,
        EcOperation.JCA_INVALID_KEY -> EcJcaCases.run(recipe)
        EcOperation.PROVIDER_MAPPING -> EcProviderMappingCases.run()
        EcOperation.XML_INTEROP -> error("A dependent NEX was invoked.")
    }
}

private const val EC_CASE_COUNT: Int = 165
