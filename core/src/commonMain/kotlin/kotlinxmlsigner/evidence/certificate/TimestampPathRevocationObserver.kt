package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.collections.snapshotList

/** An absent observation identifies an unsupplied source for this path position. */
internal data class TimestampCertificateStatusObservations(
    val pathIndex: Int,
    val ocsp: PathRevocationObservation<OfflineOcspResult>?,
    val crl: PathRevocationObservation<OfflineCrlResult>?,
)

internal sealed interface TimestampPathRevocationObservations {
    val assessment: EmbeddedTimestampPathAssessment

    data class NotAssessed(
        override val assessment: EmbeddedTimestampPathAssessment,
    ) : TimestampPathRevocationObservations

    data class Assessed(
        override val assessment: EmbeddedTimestampPathAssessment,
        val certificates: List<TimestampCertificateStatusObservations>,
    ) : TimestampPathRevocationObservations
}

/**
 * Captures one bounded source of each type per path certificate and keeps its result independent.
 */
internal class TimestampPathRevocationObserver(
    private val observer: PathRevocationEvidenceObserver = PathRevocationEvidenceObserver(),
) {
    suspend fun observe(
        assessment: EmbeddedTimestampPathAssessment,
        sources: List<TimestampCertificateStatusSources>,
        maximumOcspAge: Duration,
    ): TimestampPathRevocationObservations {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        val path =
            assessment.acceptedPathEvidence
                ?: return TimestampPathRevocationObservations.NotAssessed(assessment)
        val captured = capture(path.certificateCount, sources) { caller.ensureActive() }
        val observations = captured.mapIndexed { index, entry ->
            caller.ensureActive()
            TimestampCertificateStatusObservations(
                pathIndex = index,
                ocsp =
                    observeOcsp(
                        path = path,
                        index = index,
                        source = entry?.ocsp,
                        maximumAge = maximumOcspAge,
                    ),
                crl = observeCrl(path, index, entry?.crl),
            )
        }
        caller.ensureActive()
        return TimestampPathRevocationObservations.Assessed(
            assessment = assessment,
            certificates = snapshotList(observations),
        )
    }

    private fun capture(
        certificateCount: Int,
        sources: List<TimestampCertificateStatusSources>,
        checkpoint: () -> Unit,
    ): Array<CapturedCertificateSources?> {
        require(sources.size <= certificateCount) { "Too many TSA certificate status entries." }
        val captured = arrayOfNulls<CapturedCertificateSources>(certificateCount)
        for (source in sources) {
            checkpoint()
            val index = source.pathIndex
            require(index in captured.indices) { "Expected a TSA path certificate index." }
            require(captured[index] == null) { "Repeated TSA certificate status entry." }
            captured[index] = source.capture()
        }
        return captured
    }

    private suspend fun observeOcsp(
        path: AcceptedPathEvidence,
        index: Int,
        source: CapturedStatusSource?,
        maximumAge: Duration,
    ): PathRevocationObservation<OfflineOcspResult>? =
        when (source) {
            null -> null
            CapturedStatusSource.OverLimit ->
                PathRevocationObservation(
                    path = path,
                    targetIndex = index,
                    sourceSha256 = null,
                    status = OfflineOcspResult.Rejected(OfflineOcspRejection.INPUT_LIMIT),
                )
            is CapturedStatusSource.Der ->
                observer.observeOcsp(
                    path = path,
                    targetIndex = index,
                    responseDer = source.bytes,
                    maximumAge = maximumAge,
                )
        }

    private suspend fun observeCrl(
        path: AcceptedPathEvidence,
        index: Int,
        source: CapturedStatusSource?,
    ): PathRevocationObservation<OfflineCrlResult>? =
        when (source) {
            null -> null
            CapturedStatusSource.OverLimit ->
                PathRevocationObservation(
                    path = path,
                    targetIndex = index,
                    sourceSha256 = null,
                    status = OfflineCrlResult.Rejected(OfflineCrlRejection.INPUT_LIMIT),
                )
            is CapturedStatusSource.Der -> observer.observeCrl(path, index, source.bytes)
        }
}

internal data class CapturedCertificateSources(
    val ocsp: CapturedStatusSource?,
    val crl: CapturedStatusSource?,
)

internal sealed interface CapturedStatusSource {
    data object OverLimit : CapturedStatusSource

    data class Der(val bytes: ByteArray) : CapturedStatusSource
}

internal fun captureSource(der: ByteArray?, maximumBytes: Int): CapturedStatusSource? =
    when {
        der == null -> null
        der.size > maximumBytes -> CapturedStatusSource.OverLimit
        else -> CapturedStatusSource.Der(der.copyOf())
    }
