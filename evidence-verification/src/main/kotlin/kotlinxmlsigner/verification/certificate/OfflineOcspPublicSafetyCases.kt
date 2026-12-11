package kotlinxmlsigner.verification.certificate

import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinxmlsigner.evidence.certificate.OfflineOcspPolicy
import kotlinxmlsigner.evidence.certificate.OfflineOcspRejection
import kotlinxmlsigner.evidence.certificate.OfflineOcspResponseAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspStatus

private const val RESPONSE_OVER_LIMIT = 131_073
private const val CERTIFICATE_OVER_LIMIT = 16_385

internal class OfflineOcspPublicSafetyCases(load: (String) -> ByteArray) {
    private val response = load("DIRECT.der")
    private val target = load("TARGET.der")
    private val issuer = load("ISSUER.der")
    private val issued = Instant.parse("2026-11-21T08:47:38Z")
    private val expiry = Instant.parse("2026-11-28T08:47:38Z")
    private val assessor = OfflineOcspResponseAssessor()

    suspend fun observe(): List<String> = temporalCases() + rejectionCases() + lifecycleCases()

    private suspend fun assess(
        responseDer: ByteArray = response,
        targetDer: ByteArray = target,
        issuerDer: ByteArray = issuer,
        at: Instant = issued,
        worker: OfflineOcspResponseAssessor = assessor,
    ): OfflineOcspResult =
        worker.assess(
            responseDer = responseDer,
            targetCertificateDer = targetDer,
            issuerCertificateDer = issuerDer,
            policy = OfflineOcspPolicy(evaluationTime = at, maximumAge = 1.days),
        )

    private suspend fun temporalCases(): List<String> {
        val exact = assess()
        check(exact is OfflineOcspResult.Applicable)
        check(exact.status == OfflineOcspStatus.GOOD && exact.evaluationTime == issued)
        check(
            exact.producedAt == issued && exact.thisUpdate == issued && exact.nextUpdate == expiry,
        )
        check(assess(at = issued + 1.days) is OfflineOcspResult.Applicable)
        reject(assess(at = issued + 1.days + 1.nanoseconds), OfflineOcspRejection.STALE_EVIDENCE)
        reject(assess(at = issued - 1.nanoseconds), OfflineOcspRejection.FUTURE_EVIDENCE)
        return listOf(
            "exact-metadata|GOOD",
            "maximum-age-boundary|APPLICABLE",
            "past-maximum-age|STALE_EVIDENCE",
            "before-production|FUTURE_EVIDENCE",
        )
    }

    private suspend fun rejectionCases(): List<String> {
        reject(assess(targetDer = issuer), OfflineOcspRejection.CERTIFICATE_ID_MISMATCH)
        reject(assess(responseDer = byteArrayOf()), OfflineOcspRejection.INVALID_EVIDENCE)
        return listOf(
            "wrong-target|CERTIFICATE_ID_MISMATCH",
            "empty-response|INVALID_EVIDENCE",
        )
    }

    private suspend fun lifecycleCases(): List<String> = coroutineScope {
        val queued = OcspQueuedWorker()
        val worker = OfflineOcspResponseAssessor(queued)
        reject(
            assess(responseDer = ByteArray(RESPONSE_OVER_LIMIT), worker = worker),
            OfflineOcspRejection.INPUT_LIMIT,
        )
        reject(
            assess(targetDer = ByteArray(CERTIFICATE_OVER_LIMIT), worker = worker),
            OfflineOcspRejection.INPUT_LIMIT,
        )
        reject(
            assess(issuerDer = ByteArray(CERTIFICATE_OVER_LIMIT), worker = worker),
            OfflineOcspRejection.INPUT_LIMIT,
        )
        check(!queued.hasWork())

        val responseCopy = response.copyOf()
        val targetCopy = target.copyOf()
        val issuerCopy = issuer.copyOf()
        val inFlight =
            async(start = CoroutineStart.UNDISPATCHED) {
                assess(
                    responseDer = responseCopy,
                    targetDer = targetCopy,
                    issuerDer = issuerCopy,
                    worker = worker,
                )
            }
        check(queued.hasWork() && !inFlight.isCompleted)
        listOf(responseCopy, targetCopy, issuerCopy).forEach { it.fill(0) }
        queued.execute()
        val isolated = inFlight.await()
        check(isolated is OfflineOcspResult.Applicable && isolated.status == OfflineOcspStatus.GOOD)

        val cancelled = async(start = CoroutineStart.UNDISPATCHED) { assess(worker = worker) }
        check(queued.hasWork())
        cancelled.cancel()
        queued.execute()
        cancelled.join()
        check(cancelled.isCancelled)

        listOf(
            "response-before-dispatch|INPUT_LIMIT",
            "target-before-dispatch|INPUT_LIMIT",
            "issuer-before-dispatch|INPUT_LIMIT",
            "in-flight-input-isolation|GOOD",
            "queued-cancellation|CANCELLED",
        )
    }
}

private fun reject(result: OfflineOcspResult, expected: OfflineOcspRejection) {
    check(result is OfflineOcspResult.Rejected && result.reason == expected)
}

private class OcspQueuedWorker : CoroutineDispatcher() {
    private var work: Runnable? = null

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        check(work == null)
        work = block
    }

    fun hasWork(): Boolean = work != null

    fun execute() {
        val pending = checkNotNull(work)
        work = null
        pending.run()
    }
}
