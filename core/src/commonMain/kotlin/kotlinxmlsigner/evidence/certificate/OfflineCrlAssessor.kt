package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.withPathStatus

/** Direct, complete lists only. Capture the caller's exact bytes before worker dispatch. */
internal class OfflineCrlAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    suspend fun assess(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        evaluationTime: Instant,
    ): OfflineCrlResult =
        captured(
            crl = crlDer,
            target = targetCertificateDer,
            issuer = issuerCertificateDer,
            rejected = OfflineCrlResult::Rejected,
        ) { list, _ ->
            list.assess(evaluationTime)
        }

    suspend fun assessWithReferenceIdentity(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        evaluationTime: Instant,
    ): OfflineCrlReferenceAssessment =
        captured(
            crl = crlDer,
            target = targetCertificateDer,
            issuer = issuerCertificateDer,
            rejected = { OfflineCrlReferenceAssessment(OfflineCrlResult.Rejected(it), null) },
        ) { list, identify ->
            list.reference(evaluationTime, identify)
        }

    suspend fun inspectChronology(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
    ): OfflineCrlChronology =
        captured(
            crl = crlDer,
            target = targetCertificateDer,
            issuer = issuerCertificateDer,
            rejected = OfflineCrlChronology::Rejected,
        ) { list, identify ->
            list.chronology(identify())
        }

    private suspend fun <T> captured(
        crl: ByteArray,
        target: ByteArray,
        issuer: ByteArray,
        rejected: (OfflineCrlRejection) -> T,
        operation: (DirectCrl, () -> OfflineCrlEvidenceIdentity) -> T,
    ): T {
        currentCoroutineContext().ensureActive()
        if (
            crl.size > DIRECT_CRL_BYTES ||
                target.size > SignedCertificate.MAX_BYTES ||
                issuer.size > SignedCertificate.MAX_BYTES
        ) {
            return rejected(OfflineCrlRejection.INPUT_LIMIT)
        }
        val evidence =
            CapturedDirectCrl(
                crl = crl.copyOf(),
                target = target.copyOf(),
                issuer = issuer.copyOf(),
            )
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val result =
                withPathStatus({ rejected(it.crlRejection()) }) {
                    val list = DirectCrl.authenticate(evidence, worker::ensureActive)
                    operation(list) { evidence.identify(worker::ensureActive) }
                }
            worker.ensureActive()
            result
        }
    }
}
