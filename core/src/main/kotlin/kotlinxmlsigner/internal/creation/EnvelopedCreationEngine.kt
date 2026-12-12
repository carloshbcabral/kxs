package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import java.security.PublicKey
import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort
import kotlinxmlsigner.internal.xml.XmlDocument

/** Creates one bounded enveloped signature and verifies the final serialized document. */
internal class EnvelopedCreationEngine(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
) {
    private val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(
        xml: String,
        keyPair: KeyPair,
        signedInfoMethod: SignatureCanonicalization,
        referenceMethod: SignatureCanonicalization,
        referenceUri: String,
    ): String =
        create(
            source = prepareSource(xml),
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
        val source = prepareSource(xml)
        val signer = newSigner()
        val width = signer.signatureWidth(publicKey)
        val prepared =
            prepare(
                source = source,
                placeholderWidth = width,
                methods = methods,
                target = EnvelopedCreationTarget(referenceUri),
            )
        val signedInfo = documents.prepareSigning(prepared.input)
        work.checkpoint()
        val response = requestExternalSignature(sign, signedInfo)
        work.checkpoint()
        val signature = signer.importSignature(response, publicKey, width)
        val serialized = documents.serialize(prepared.place(signature))
        documents.verifyFinal(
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
            source = prepareSource(xml),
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
        val source = prepareSource(xml)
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
            prepare(
                source = source,
                placeholderWidth = signer.signatureWidth(keyPair.public),
                methods = methods,
                target = target,
                leafCertificate = leafCertificate,
            )
        return documents.complete(
            input = prepared.input,
            publicKey = keyPair.public,
            sign = { signer.sign(keyPair.private, keyPair.public, it) },
            finalDocument = prepared.place,
            validateFinal = target.validateFinal,
        )
    }

    private fun prepare(
        source: XmlSnapshot,
        placeholderWidth: Int,
        methods: EnvelopedCanonicalization,
        target: EnvelopedCreationTarget,
        leafCertificate: ByteArray? = null,
    ): PreparedEnvelopedCreation {
        val builder =
            CreationSignatureTree(
                signedInfoMethod = methods.signedInfo,
                referenceMethod = methods.reference,
                referenceUri = target.uri,
                signatureMethod = signatureMethod,
                checkpoint = work.checkpoint,
                leafCertificate = leafCertificate,
            )
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = operationLimits.maxCanonicalBytes,
                delegate = JcaSignatureCrypto(rsaPolicy = rsaPolicy, checkpoint = work.checkpoint),
                checkpoint = work.checkpoint,
            )
        val canonical =
            SignatureCanonicalWork(
                limits = operationLimits,
                xmlOutputLimit = xmlLimits.maxOutputBytes,
                work = work,
            )
        val reference =
            XmlReferenceSelection.resolve(
                snapshot = source,
                present = true,
                value = target.uri,
                work = work,
            )
        val referenceBytes = canonical.write(reference, methods.reference, isSignedInfo = false)
        val digest = crypto.digest(referenceBytes)
        val place: (ByteArray) -> XmlDocument = { value ->
            builder.place(
                source = source,
                digest = digest,
                signature = value,
                insertion = target.insertion,
            )
        }
        val unsigned = documents.snapshot(place(ByteArray(placeholderWidth)))
        return PreparedEnvelopedCreation(
            input =
                CreationSigningInput(
                    unsigned = unsigned,
                    canonical = canonical,
                    method = methods.signedInfo,
                    referenceBytes = referenceBytes.size.toLong(),
                    crypto = crypto,
                ),
            place = place,
        )
    }

    private fun prepareSource(xml: String): XmlSnapshot {
        work.checkpoint()
        if (operationLimits.maxReferences < 1) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (operationLimits.maxTransformsPerReference < REQUIRED_TRANSFORMS) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        val source =
            XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
        documents.requireUnsigned(source)
        if (operationLimits.maxDigestLexicalCharacters < SHA256_DIGEST_LEXICAL_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return source
    }

    private fun newSigner(): CreationJca =
        CreationJca(
            policy = rsaPolicy,
            method = signatureMethod,
            maximumSignatureBytes = operationLimits.maxSignatureBytes,
            maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )

    private companion object {
        const val REQUIRED_TRANSFORMS: Int = 2
        const val SHA256_DIGEST_LEXICAL_CHARACTERS: Int = 44
    }
}

internal data class EnvelopedCreationTarget(
    val uri: String,
    val insertion: Int? = null,
    val validateFinal: ((XmlSnapshot, SignatureEngineResult) -> Unit)? = null,
)

private data class PreparedEnvelopedCreation(
    val input: CreationSigningInput<PublicKey>,
    val place: (ByteArray) -> XmlDocument,
)

internal data class EnvelopedCanonicalization(
    val signedInfo: SignatureCanonicalization,
    val reference: SignatureCanonicalization,
)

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
