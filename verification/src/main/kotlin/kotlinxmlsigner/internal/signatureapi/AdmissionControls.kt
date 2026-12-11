package kotlinxmlsigner.internal.signatureapi

import java.io.File
import java.security.Security
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection

private const val AD_MATRIX_SHA: String =
    "af75c3469261347d7426268ca24288e70b460aef6271ce316fd228ea595596bc"
private const val AD_CASE_COUNT = 49
private const val AD_REAL_CASE_COUNT = 26
private const val AD_ID_DIGITS = 3

internal class AdEvidence {
    var realVerifyCalls: Int = 0
    var realDigestCalls: Int = 0
}

internal enum class AdSubject {
    REAL_ENGINE,
    INTERNAL_ADMISSION_CONTRACT,
    SOURCE_COVERAGE_UNIT,
    NAMESPACE_REQUIREMENT_UNIT,
    PROJECTION_GUARD_UNIT,
}

internal class AdCase(
    val id: String,
    val subject: AdSubject,
    val operation: suspend (AdEvidence) -> Unit,
) {
    // Harness boundary: retain unexpected runtime failures as FAIL diagnostics, never PASS.
    // Review this exception if reporting begins to execute product work or perform recovery.
    @Suppress("TooGenericExceptionCaught")
    suspend fun evaluate(): AdObservation {
        val evidence = AdEvidence()
        return try {
            operation(evidence)
            if (subject == AdSubject.REAL_ENGINE) {
                check(evidence.realVerifyCalls > 0)
            }
            AdObservation(id = id, subject = subject, evidence = evidence, error = null)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: RuntimeException) {
            AdObservation(id = id, subject = subject, evidence = evidence, error = failure)
        }
    }
}

internal data class AdObservation(
    val id: String,
    val subject: AdSubject,
    val evidence: AdEvidence,
    val error: RuntimeException?,
)

/**
 * Host entry only; no production source/class, fake crypto engine or new dependency is embedded.
 */
internal object AdmissionControls {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking { runAdmissionControls(arguments) }
}

internal suspend fun runAdmissionControls(
    arguments: Array<String>,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): Unit {
    require(arguments.size == 2) {
        "Expected existing smoke inputs and independently verified supplement root."
    }
    val inputs =
        AdInputs(
            existing = File(arguments[0]).canonicalFile,
            supplement = File(arguments[1]).canonicalFile,
        )
    val before = Security.getProviders()
    val controls = adRunnerControls()
    val cases = adCases(inputs = inputs, workerDispatcher = workerDispatcher)
    val results = withContext(workerDispatcher) { cases.map { it.evaluate() } }
    val after = Security.getProviders()
    val isProviderStable =
        before.size == after.size && before.indices.all { before[it] === after[it] }
    val isAllPassed = results.all { it.error == null } && controls.all { it } && isProviderStable
    val rows =
        results.joinToString(",") { result ->
            val status = if (result.error == null) "PASS" else "FAIL"
            val observation = if (result.error == null) "MATCH" else "ASSERTION_OR_RUNTIME_FAILURE"
            """{"id":"${result.id}","subject":"${result.subject}","status":"$status","observation":"$observation","realEngineVerifyCalls":${result.evidence.realVerifyCalls},"realEngineDigestCalls":${result.evidence.realDigestCalls}}"""
        }
    val controlRows =
        controls
            .mapIndexed { index, pass ->
                """{"id":"ARC${index + 1}","status":"${if(pass) "PASS" else "FAIL"}"}"""
            }
            .joinToString(",")
    System.out.println(
        """{"completed":true,"allPassed":$isAllPassed,"matrix":"xml-signature-admission-v1","matrixSha256":"$AD_MATRIX_SHA","count":49,"scope":"MIXED_EXPLICIT_CRYPTO_AND_COVERAGE_CONTRACTS","providersUnchanged":$isProviderStable,"full144":"NEX","ART":"NEX","runnerControls":[$controlRows],"cases":[$rows]}""",
    )
    results.mapNotNull { it.error }.forEach { it.printStackTrace(System.err) }
    check(isAllPassed) { "Private admission matrix failed." }
}

private fun adCases(inputs: AdInputs, workerDispatcher: CoroutineDispatcher): List<AdCase> {
    val result =
        (adRealCasesA(inputs = inputs, workerDispatcher = workerDispatcher) +
                adRealCasesB(inputs) +
                adRealNamespaceCases(inputs) +
                adContractCases(inputs) +
                adSourceUnitCases() +
                adNamespaceUnitCases() +
                adGuardCases() +
                adLimitCancellationCases(inputs = inputs, workerDispatcher = workerDispatcher))
            .sortedBy { it.id }
    check(
        result.map { it.id } ==
            (1..AD_CASE_COUNT).map { "AD" + it.toString().padStart(AD_ID_DIGITS, '0') },
    )
    check(result.count { it.subject == AdSubject.REAL_ENGINE } == AD_REAL_CASE_COUNT)
    return result
}

private fun adRunnerControls(): List<Boolean> =
    listOf(
        adFailure { adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {} }
            is IllegalStateException,
        adFailure { adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {} }
            is IllegalStateException,
        adFailure { adExpectReference(XmlReferenceRejection.FOREIGN_SNAPSHOT) {} }
            is IllegalStateException,
        adFailure { check(false) } is IllegalStateException,
        adFailure {} == null,
        adFailure {
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                throw XmlReferenceException(
                    XmlReferenceRejection.FOREIGN_SNAPSHOT,
                )
            }
        }
            is XmlReferenceException,
    )

// Negative runner controls must retain the actual runtime subtype; cancellation is never a result.
// Review when adding side effects or recovery to this non-suspending observation boundary.
@Suppress("TooGenericExceptionCaught")
private fun adFailure(operation: () -> Unit): RuntimeException? =
    try {
        operation()
        null
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: RuntimeException) {
        failure
    }
