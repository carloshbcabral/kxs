package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.internal.certificate.PathInputs

/** The path operation transfers its private snapshot and detached, verified anchor here. */
internal class AcceptedPathEvidence(
    inputs: PathInputs,
    private val anchor: ByteArray,
    val validationTime: Instant,
) {
    private val certificates = inputs.certificates

    val certificateCount: Int
        get() = certificates.size

    fun copyCertificate(index: Int): ByteArray = certificates[index].copyOf()

    fun copyIssuer(index: Int): ByteArray {
        require(index in certificates.indices) { "Expected an accepted path certificate index." }
        return (certificates.getOrNull(index + 1) ?: anchor).copyOf()
    }

    fun copyAnchor(): ByteArray = anchor.copyOf()
}
