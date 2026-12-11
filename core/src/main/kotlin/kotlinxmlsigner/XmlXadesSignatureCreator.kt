package kotlinxmlsigner

import java.security.PrivateKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xades.XadesCreationEngine
import kotlinxmlsigner.internal.xades.XadesCreationInputs
import kotlinxmlsigner.internal.xades.XadesCreationProfile

/**
 * Creates directly incorporated Classic BES and Baseline B-B signatures over a single independently
 * selected XML subtree. Both operations generate a second Reference over the SignedProperties and
 * append the signature to the document root.
 *
 * Keep the caller-owned certificate DER stable during the initial synchronous capture, which
 * accepts 1 to 16,384 bytes. Certificate processing and signing run on the borrowed worker. The
 * caller owns the matching private key and may pass an opaque Android Keystore handle. Register the
 * unqualified Id attribute for generated elements. Cancellation propagates.
 */
public class XmlXadesSignatureCreator(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val limits =
        SignatureVerificationOptions(
            xml = xmlLimits,
            reference = referenceLimits,
            signature = signatureLimits,
            receipt = XmlSignatureReceiptLimits(),
            rsa = rsaPolicy,
        )
    private val creation = SignatureCreationOperations(limits, workerDispatcher)

    /** Uses the Classic SigningCertificate property with a SHA-256 digest and IssuerSerial. */
    public suspend fun createClassicBes(
        xml: String,
        privateKey: PrivateKey,
        certificateDer: ByteArray,
        options: XmlXadesSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlXadesSignatureCreation =
        create(
            request =
                XadesCreationInputs(
                    xml = xml,
                    privateKey = privateKey,
                    certificateDer = certificateDer,
                    options = options,
                    profile = XadesCreationProfile.CLASSIC_BES,
                ),
            idPolicy = idPolicy,
        )

    /** Uses the Baseline SigningCertificateV2 property with a SHA-256 digest. */
    public suspend fun createBaselineBb(
        xml: String,
        privateKey: PrivateKey,
        certificateDer: ByteArray,
        options: XmlXadesSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlXadesSignatureCreation =
        create(
            request =
                XadesCreationInputs(
                    xml = xml,
                    privateKey = privateKey,
                    certificateDer = certificateDer,
                    options = options,
                    profile = XadesCreationProfile.BASELINE_B_B,
                ),
            idPolicy = idPolicy,
        )

    private suspend fun create(
        request: XadesCreationInputs,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlXadesSignatureCreation {
        currentCoroutineContext().ensureActive()
        if (request.certificateDer.size !in 1..SigningCertificateInput.MAXIMUM_BYTES) {
            return rejected(SignatureFailure.Shape(SignatureRejection.VALUE_LIMIT))
        }
        val input = request.copy(certificateDer = request.certificateDer.copyOf())
        return creation.creating(onFailure = ::rejected) { work ->
            val verification = SignatureVerificationInputs(limits, work)
            XadesCreationEngine(
                    limits = limits,
                    idPolicy = verification.idPolicy(idPolicy),
                    work = work,
                    verificationInputs = verification,
                )
                .create(input)
        }
    }

    private fun rejected(failure: SignatureFailure): XmlXadesSignatureCreation.Rejected =
        XmlXadesSignatureCreation.Rejected(SignaturePublicMapping.failure(failure))
}
