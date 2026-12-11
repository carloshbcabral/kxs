package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** An offline path observation for the exact caller-supplied leaf and validation date. */
public class OfflineCertificatePathResult
internal constructor(
    /** Outcome of the bounded certificate-path check. */
    public val path: OfflinePathStatus,
    /** Exact caller date used for path validity comparisons. */
    public val validationTime: Instant,
    acceptedAnchor: ByteArray?,
    expectedLeaf: ByteArray?,
) {
    private val anchor = acceptedAnchor?.copyOf()
    private val leaf = expectedLeaf

    /** Explicit caller anchor selected by the platform, copied for the caller. */
    public val acceptedAnchorDer: ByteArray?
        get() = anchor?.copyOf()

    /** Exact expected leaf bytes, available when their size was admitted. */
    public val expectedLeafCertificateDer: ByteArray?
        get() = leaf?.copyOf()

    /** Revocation is outside this assessment. */
    public val revocation: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED
}

/**
 * Checks an explicit certificate path with Android PKIX at the caller's validation date.
 *
 * The caller supplies the expected leaf, ordered path and anchors. No path construction, system
 * roots, network fetch or revocation check occurs. The observation does not establish certificate
 * identity, document integrity, trusted signing time, or application authorization.
 */
public class OfflineCertificatePathAssessor(
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val workerDispatcher = workerDispatcher

    /**
     * Checks [orderedPath] leaf-first and excluding the anchor. Its first certificate must exactly
     * match [expectedLeafCertificateDer]. Each DER certificate is bounded to 16,384 bytes. The
     * complete path and the explicit anchor set can each contain at most eight certificates, with a
     * shared 131,072 byte budget. Keep input collections and bytes stable until the inputs are
     * copied. The supplied [validationTime] is not trusted time.
     */
    public suspend fun assess(
        expectedLeafCertificateDer: ByteArray,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): OfflineCertificatePathResult {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        if (
            expectedLeafCertificateDer.isEmpty() ||
                expectedLeafCertificateDer.size > CERTIFICATE_BYTES
        ) {
            return OfflineCertificatePathResult(
                path = OfflinePathStatus.INPUT_LIMIT,
                validationTime = validationTime,
                acceptedAnchor = null,
                expectedLeaf = null,
            )
        }
        val leaf = expectedLeafCertificateDer.copyOf()
        return try {
            val path =
                OfflinePathCapture.inputs(
                    path = orderedPath,
                    anchors = explicitAnchors,
                    date = validationTime,
                    checkpoint = { caller.ensureActive() },
                )
            withContext(workerDispatcher) {
                val worker = coroutineContext
                val (status, acceptedPath) =
                    platformAcceptedPath {
                        OfflinePathEngine.assess(leaf, path) { worker.ensureActive() }
                    }
                worker.ensureActive()
                OfflineCertificatePathResult(
                    path = status,
                    validationTime = validationTime,
                    acceptedAnchor = acceptedPath?.copyAnchor(),
                    expectedLeaf = leaf,
                )
            }
        } catch (failure: PathRejection) {
            caller.ensureActive()
            OfflineCertificatePathResult(
                path = failure.status,
                validationTime = validationTime,
                acceptedAnchor = null,
                expectedLeaf = leaf,
            )
        }
    }
}
