package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.CertificatePaths
import kotlinxmlsigner.internal.certificate.PathInputs
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.withPathStatus

internal typealias OfflinePathStatus = CertificatePathStatus

internal enum class OfflineUnassessed {
    NOT_ASSESSED,
}

/** Validation of a supplied path alone makes no assertion about revocation. */
internal class OfflineCertificatePathResult(
    val path: OfflinePathStatus,
    val validationTime: Instant,
    private val anchor: ByteArray?,
    private val leaf: ByteArray?,
) {
    val acceptedAnchorDer: ByteArray?
        get() = anchor?.copyOf()

    val expectedLeafCertificateDer: ByteArray?
        get() = leaf?.copyOf()

    val revocation = OfflineUnassessed.NOT_ASSESSED
}

internal class OfflineCertificatePathAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    suspend fun assess(
        expectedLeafCertificateDer: ByteArray,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): OfflineCertificatePathResult {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        if (expectedLeafCertificateDer.size !in 1..SignedCertificate.MAX_BYTES) {
            return OfflineCertificatePathResult(
                path = OfflinePathStatus.INPUT_LIMIT,
                validationTime = validationTime,
                anchor = null,
                leaf = null,
            )
        }
        val leaf = expectedLeafCertificateDer.copyOf()
        return withPathStatus(
            { status ->
                caller.ensureActive()
                OfflineCertificatePathResult(
                    path = status,
                    validationTime = validationTime,
                    anchor = null,
                    leaf = leaf,
                )
            },
        ) {
            val inputs = PathInputs(signer = leaf, path = orderedPath, anchors = explicitAnchors)
            withContext(workerDispatcher) {
                val worker = coroutineContext
                val anchor =
                    CertificatePaths(worker::ensureActive).acceptedAnchor(inputs, validationTime)
                OfflineCertificatePathResult(
                    path = OfflinePathStatus.PATH_ACCEPTED,
                    validationTime = validationTime,
                    anchor = anchor,
                    leaf = leaf,
                )
            }
        }
    }
}
