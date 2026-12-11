package kotlinxmlsigner.verification.certificate

import java.security.cert.CRLReason
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

private const val CRL_LIMIT = 131_072
private const val CERTIFICATE_LIMIT = 16_384

internal class OfflineCrlPublicCases(load: (String) -> ByteArray) {
    private val list = load("DIRECT_COMPLETE.der")
    private val issuer = load("ISSUER.der")
    private val target = load("LISTED.der")
    private val unlisted = load("UNLISTED.der")
    private val foreign = load("FOREIGN.der")
    private val issuedAt = Instant.parse("2026-11-21T09:14:08Z")
    private val expiresAt = Instant.parse("2026-11-28T09:14:08Z")
    private val revokedAt = Instant.parse("2026-11-21T09:13:08Z")
    private val assessor = OfflineCrlAssessor()

    suspend fun observe(): List<String> =
        observeSignedStatus() +
            observeInputRejections() +
            observeInputBounds() +
            observeHostLifecycle()

    private suspend fun observeSignedStatus(): List<String> {
        checkRevoked(
            assessor.assess(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            ),
        )
        val absent =
            assessor.assess(
                crlDer = list,
                targetCertificateDer = unlisted,
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            )
        check(absent is OfflineCrlResult.NotListed)
        check(absent.evaluationTime == issuedAt)
        check(absent.thisUpdate == issuedAt && absent.nextUpdate == expiresAt)

        val beforeIssue = issuedAt - 1.nanoseconds
        checkUnavailable(
            assessor.assess(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = beforeIssue,
            ),
            OfflineCrlUnavailableReason.FUTURE_LIST,
            beforeIssue,
        )
        val lastInstant = expiresAt - 1.nanoseconds
        val last =
            assessor.assess(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = lastInstant,
            )
        check(last is OfflineCrlResult.Revoked && last.evaluationTime == lastInstant)
        checkUnavailable(
            assessor.assess(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = expiresAt,
            ),
            OfflineCrlUnavailableReason.STALE_LIST,
            expiresAt,
        )
        return listOf(
            "LISTED_EXACT_THIS_UPDATE",
            "NOT_LISTED",
            "FUTURE_BY_ONE_NANOSECOND",
            "APPLICABLE_BEFORE_NEXT_UPDATE",
            "STALE_AT_NEXT_UPDATE",
        )
    }

    private suspend fun observeInputRejections(): List<String> {
        checkRejected(
            assessor.assess(
                crlDer = list,
                targetCertificateDer = foreign,
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            ),
            OfflineCrlRejection.ISSUER_MISMATCH,
        )
        checkRejected(
            assessor.assess(
                crlDer = byteArrayOf(),
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            ),
            OfflineCrlRejection.INVALID_EVIDENCE,
        )
        return listOf("FOREIGN_TARGET", "EMPTY_LIST")
    }

    private suspend fun observeInputBounds(): List<String> {
        val neverDispatch =
            object : CoroutineDispatcher() {
                override fun dispatch(context: CoroutineContext, block: Runnable) {
                    error("An oversized input reached the CRL worker.")
                }
            }
        val bounded = OfflineCrlAssessor(neverDispatch)
        checkRejected(
            bounded.assess(
                crlDer = ByteArray(CRL_LIMIT + 1),
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            ),
            OfflineCrlRejection.INPUT_LIMIT,
        )
        checkRejected(
            bounded.assess(
                crlDer = list,
                targetCertificateDer = ByteArray(CERTIFICATE_LIMIT + 1),
                issuerCertificateDer = issuer,
                evaluationTime = issuedAt,
            ),
            OfflineCrlRejection.INPUT_LIMIT,
        )
        checkRejected(
            bounded.assess(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = ByteArray(CERTIFICATE_LIMIT + 1),
                evaluationTime = issuedAt,
            ),
            OfflineCrlRejection.INPUT_LIMIT,
        )
        return listOf(
            "CRL_LIMIT_BEFORE_DISPATCH",
            "TARGET_LIMIT_BEFORE_DISPATCH",
            "ISSUER_LIMIT_BEFORE_DISPATCH",
        )
    }

    private suspend fun observeHostLifecycle(): List<String> = coroutineScope {
        val dispatcher = HeldCrlDispatcher()
        val queued = OfflineCrlAssessor(dispatcher)
        val listCopy = list.copyOf()
        val targetCopy = target.copyOf()
        val issuerCopy = issuer.copyOf()
        val snapshot =
            async(start = CoroutineStart.UNDISPATCHED) {
                queued.assess(
                    crlDer = listCopy,
                    targetCertificateDer = targetCopy,
                    issuerCertificateDer = issuerCopy,
                    evaluationTime = issuedAt,
                )
            }
        check(dispatcher.hasWork && !snapshot.isCompleted)
        listCopy.fill(0)
        targetCopy.fill(0)
        issuerCopy.fill(0)
        dispatcher.release()
        checkRevoked(snapshot.await())

        val cancelled =
            async(start = CoroutineStart.UNDISPATCHED) {
                queued.assess(
                    crlDer = list,
                    targetCertificateDer = target,
                    issuerCertificateDer = issuer,
                    evaluationTime = issuedAt,
                )
            }
        check(dispatcher.hasWork && !cancelled.isCompleted)
        cancelled.cancel()
        dispatcher.release()
        cancelled.join()
        check(cancelled.isCancelled)
        listOf("OWNED_SNAPSHOT", "QUEUED_CANCELLATION")
    }

    private fun checkRevoked(value: OfflineCrlResult) {
        check(value is OfflineCrlResult.Revoked)
        check(value.evaluationTime == issuedAt && value.thisUpdate == issuedAt)
        check(value.nextUpdate == expiresAt && value.revocationTime == revokedAt)
        check(value.revocationReason == CRLReason.CESSATION_OF_OPERATION)
    }

    private fun checkUnavailable(
        value: OfflineCrlResult,
        reason: OfflineCrlUnavailableReason,
        evaluationTime: Instant,
    ) {
        check(value is OfflineCrlResult.Unavailable && value.reason == reason)
        check(value.evaluationTime == evaluationTime)
        check(value.thisUpdate == issuedAt && value.nextUpdate == expiresAt)
    }

    private fun checkRejected(value: OfflineCrlResult, reason: OfflineCrlRejection) {
        check(value is OfflineCrlResult.Rejected && value.reason == reason)
    }
}

private class HeldCrlDispatcher : CoroutineDispatcher() {
    private var task: Runnable? = null

    val hasWork: Boolean
        get() = task != null

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        check(!hasWork)
        task = block
    }

    fun release() {
        val pending = checkNotNull(task)
        task = null
        pending.run()
    }
}
