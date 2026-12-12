package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import java.security.PublicKey
import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

/** Creates one bounded enveloped signature and verifies the final serialized document. */
internal class EnvelopedCreationEngine(
    xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
) {
    private val preparation =
        EnvelopePreparation(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
            signatureMethod = signatureMethod,
            operations = JcaSignatureCrypto(rsaPolicy, work.checkpoint),
        )

    fun create(
        xml: String,
        keyPair: KeyPair,
        signedInfoMethod: SignatureCanonicalization,
        referenceMethod: SignatureCanonicalization,
        referenceUri: String,
    ): String =
        create(
            source = preparation.admitEnveloped(xml),
            keyPair = keyPair,
            methods =
                EnvelopedCanonicalization(
                    signedInfo = signedInfoMethod,
                    reference = referenceMethod,
                ),
            target = EnvelopedCreationTarget(referenceUri),
        )

    suspend fun createWithSigner(
        xml: String,
        publicKey: PublicKey,
        methods: EnvelopedCanonicalization,
        referenceUri: String,
        sign: suspend (ByteArray) -> ByteArray,
    ): String {
        val source = preparation.admitEnveloped(xml)
        val signer = newSigner()
        val width = signer.signatureWidth(publicKey)
        val prepared =
            preparation.enveloped(
                source = source,
                placeholderWidth = width,
                methods = methods,
                target = EnvelopedCreationTarget(referenceUri),
            )
        val signedInfo = preparation.documents.prepareSigning(prepared.input)
        work.checkpoint()
        val response = requestExternalSignature(sign, signedInfo)
        work.checkpoint()
        val signature = signer.importSignature(response, publicKey, width)
        val serialized = preparation.documents.serialize(prepared.place(signature))
        preparation.documents.verifyFinal(
            serialized = serialized,
            publicKey = publicKey,
            crypto = prepared.input.crypto,
        )
        work.checkpoint()
        return serialized
    }

    fun createWithLeafCertificate(xml: String, keyPair: KeyPair, certificate: ByteArray): String {
        val method = checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.C14N10))
        return create(
            source = preparation.admitEnveloped(xml),
            keyPair = keyPair,
            methods = EnvelopedCanonicalization(signedInfo = method, reference = method),
            target = EnvelopedCreationTarget(uri = ""),
            leafCertificate = certificate,
        )
    }

    fun createSamlAssertion(xml: String, keyPair: KeyPair): String =
        createSaml(xml, keyPair, SamlAssertionCreation(work)::target)

    fun createSamlResponse(xml: String, keyPair: KeyPair): String =
        createSaml(xml, keyPair, SamlResponseCreation(work)::target)

    fun createSamlMetadata(xml: String, keyPair: KeyPair): String =
        createSaml(xml, keyPair, SamlMetadataCreation(work)::target)

    private fun createSaml(
        xml: String,
        keyPair: KeyPair,
        plan: (XmlSnapshot) -> EnvelopedCreationTarget,
    ): String {
        val source = preparation.admitEnveloped(xml)
        val target = plan(source)
        val exclusive =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        return create(
            source = source,
            keyPair = keyPair,
            methods = EnvelopedCanonicalization(signedInfo = exclusive, reference = exclusive),
            target = target,
        )
    }

    private fun create(
        source: XmlSnapshot,
        keyPair: KeyPair,
        methods: EnvelopedCanonicalization,
        target: EnvelopedCreationTarget,
        leafCertificate: ByteArray? = null,
    ): String {
        val signer = newSigner()
        val prepared =
            preparation.enveloped(
                source = source,
                placeholderWidth = signer.signatureWidth(keyPair.public),
                methods = methods,
                target = target,
                leafCertificate = leafCertificate,
            )
        return preparation.documents.complete(
            input = prepared.input,
            publicKey = keyPair.public,
            sign = { signer.sign(keyPair.private, keyPair.public, it) },
            finalDocument = prepared.place,
            validateFinal = target.validateFinal,
        )
    }

    private fun newSigner(): CreationJca =
        CreationJca(
            policy = rsaPolicy,
            method = signatureMethod,
            maximumSignatureBytes = operationLimits.maxSignatureBytes,
            maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )
}

// Only exceptions from the caller's callback cross this boundary. Cancellation and fatal errors
// keep their established abort behavior; arbitrary callback diagnostics do not enter results.
@Suppress("TooGenericExceptionCaught")
private suspend fun requestExternalSignature(
    sign: suspend (ByteArray) -> ByteArray,
    signedInfo: ByteArray,
): ByteArray =
    try {
        sign(signedInfo)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: Exception) {
        rethrowProviderAbort(failure)
        rejectSignature(SignatureRejection.PROVIDER_FAILURE)
    }
