package kotlinxmlsigner.internal.soap

import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

/** Android binding for both supplied keys and independently pinned certificates. */
internal class SoapSwaContentVerification(
    options: SignatureVerificationOptions,
    attachmentLimits: SoapSwaLimits,
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val worker =
        SoapSwaVerification<PublicKey>(
            options = options,
            attachmentLimits = attachmentLimits,
            dispatcher = dispatcher,
            createCrypto = { checkpoint -> JcaSignatureCrypto(options.rsa, checkpoint) },
            content = { bytes, media, limits ->
                SoapAttachmentContent(limits, dispatcher).canonicalize(bytes, media)
            },
        )

    suspend fun verify(
        xml: String,
        key: PublicKey,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements = SoapSwaRequirements(),
    ): SoapSwaCheck =
        worker
            .verify(
                xml = xml,
                credential = SoapVerificationCredential.Key(key),
                parts = parts,
                requirements = requirements,
            )
            .check

    suspend fun verifyWithPinnedCertificate(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements = SoapSwaRequirements(),
    ): SoapSwaCheck =
        worker
            .verify(
                xml = xml,
                credential =
                    SoapVerificationCredential.Pinned(JcaSoapCertificatePin(expectedCertificate)),
                parts = parts,
                requirements = requirements,
            )
            .check

    suspend fun authenticatePinnedParts(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements,
    ): SoapSwaAuthenticated? =
        worker
            .verify(
                xml = xml,
                credential =
                    SoapVerificationCredential.Pinned(JcaSoapCertificatePin(expectedCertificate)),
                parts = parts,
                requirements = requirements,
                project = true,
            )
            .authenticated
}
