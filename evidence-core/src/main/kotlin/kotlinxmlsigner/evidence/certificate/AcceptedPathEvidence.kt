package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant

/** Exact certificate identities from the operation-owned path accepted by PKIX. */
internal class AcceptedPathEvidence(snapshot: PathSnapshot, private val anchor: ByteArray) {
    private val certificates = snapshot.path

    val validationTime: Instant = snapshot.date

    val certificateCount: Int
        get() = certificates.size

    fun copyCertificate(index: Int): ByteArray = certificates[index].copyOf()

    fun copyIssuer(index: Int): ByteArray {
        require(index in certificates.indices) { "Expected an accepted path certificate index." }
        return (certificates.getOrNull(index + 1) ?: anchor).copyOf()
    }

    fun copyAnchor(): ByteArray = anchor.copyOf()
}
