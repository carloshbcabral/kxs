package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse

internal const val CERTIFICATE_BYTES: Int = 16_384
internal const val CERTIFICATE_TOTAL_BYTES: Int = 131_072
internal const val PATH_CERTIFICATES: Int = 8
internal const val ANCHORS: Int = 8
internal const val RESPONSE_BYTES: Int = 131_072
internal const val WIRE_DEPTH: Int = 32
internal const val WIRE_NODES: Int = 4096

// Arrays are detached once before suspension; generated copy/equality would expose shallow
// semantics.
// Revisit only after replacing every byte-array member with a qualified immutable value type.
@Suppress("detekt.UseDataClass")
internal class PathSnapshot(
    val path: List<ByteArray>,
    val anchors: List<ByteArray>,
    val date: Instant,
)

internal object OfflinePathCapture {
    fun binding(response: AuthenticatedTimestampResponse): AuthenticatedBinding {
        // These getters return detached bounded arrays from the authenticated response API.
        val wire = response.responseDer
        val signer = response.signerCertificateDer
        require(wire.size <= RESPONSE_BYTES && signer.size <= CERTIFICATE_BYTES) {
            "Authenticated response is outside the pinned source profile."
        }
        val generation = response.generationTime
        return AuthenticatedBinding(
            response = wire,
            signer = signer,
            generationProjection = generation.instant,
            generationFraction = generation.fractionalSeconds,
        )
    }

    fun inputs(
        path: List<ByteArray>,
        anchors: List<ByteArray>,
        date: Instant,
        checkpoint: () -> Unit,
    ): PathSnapshot {
        checkpoint()
        if (path.size > PATH_CERTIFICATES || anchors.size > ANCHORS) {
            rejectPath(OfflinePathStatus.INPUT_LIMIT)
        }
        // Do not trust a custom collection's reported size to bound iterator traversal.
        val pathReferences = references(path, PATH_CERTIFICATES, checkpoint)
        val anchorReferences = references(anchors, ANCHORS, checkpoint)
        var total = 0L
        for (bytes in pathReferences + anchorReferences) {
            checkpoint()
            total += bytes.size.toLong()
            if (
                bytes.isEmpty() || bytes.size > CERTIFICATE_BYTES || total > CERTIFICATE_TOTAL_BYTES
            ) {
                rejectPath(OfflinePathStatus.INPUT_LIMIT)
            }
        }
        fun copy(values: List<ByteArray>): List<ByteArray> = values.map { bytes ->
            checkpoint()
            bytes.copyOf()
        }
        return PathSnapshot(
            path = copy(pathReferences),
            anchors = copy(anchorReferences),
            date = date,
        )
    }

    private fun references(
        values: List<ByteArray>,
        limit: Int,
        checkpoint: () -> Unit,
    ): List<ByteArray> {
        val result = ArrayList<ByteArray>(limit)
        for (value in values) {
            checkpoint()
            if (result.size == limit) rejectPath(OfflinePathStatus.INPUT_LIMIT)
            result.add(value)
        }
        return result
    }
}
