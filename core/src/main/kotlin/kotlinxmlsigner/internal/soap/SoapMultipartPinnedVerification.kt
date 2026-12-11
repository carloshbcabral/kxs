package kotlinxmlsigner.internal.soap

import java.security.cert.X509Certificate

/** Parses one package and passes only its own parts to the existing all-or-nothing verifier. */
internal class SoapMultipartPinnedVerification(
    private val reader: SoapMultipartReader,
    private val verifier: SoapSwaContentVerification,
) {
    suspend fun verify(
        contentType: String,
        received: ByteArray,
        expectedCertificate: X509Certificate,
        expectedMedia: Map<String, SoapAttachmentMedia>,
        requirements: SoapSwaRequirements,
    ): SoapSwaCheck {
        val owned = reader.read(contentType = contentType, received = received)
        return verifier.verifyWithPinnedCertificate(
            xml = owned.envelope,
            expectedCertificate = expectedCertificate,
            parts = owned.attachmentsFor(expectedMedia),
            requirements = requirements,
        )
    }
}
