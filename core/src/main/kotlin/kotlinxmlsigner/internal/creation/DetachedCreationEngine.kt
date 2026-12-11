package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import kotlinxmlsigner.XmlCreatedDetachedSignature
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlDetachedSignatureOptions
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.detached.DetachedReferenceUri
import kotlinxmlsigner.internal.detached.DetachedResourceWork
import kotlinxmlsigner.internal.detached.DetachedSignatureEngine
import kotlinxmlsigner.internal.detached.DetachedSignatureParser
import kotlinxmlsigner.internal.detached.OpaqueExternalResourceSnapshot
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument

/** Direct bytes are frozen once and reused for serialized self-verification, without a resolver. */
internal class DetachedCreationEngine(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    private val work: XmlSelectionWork,
) {
    fun create(
        content: ByteArray,
        keyPair: KeyPair,
        options: XmlDetachedSignatureOptions,
        resourceLimits: XmlDetachedResourceLimits,
    ): XmlCreatedDetachedSignature {
        val uri = DetachedReferenceUri.require(options.referenceUri, work)
        val resourceWork =
            DetachedResourceWork(resourceLimits, operationLimits.maxReferenceBytes, work.checkpoint)
        val resource =
            OpaqueExternalResourceSnapshot.capture(
                referenceUri = uri,
                borrowed = content,
                work = resourceWork,
                digestPasses = 2,
            )
        val method = SignatureMethod.fromUri(options.signatureAlgorithm.uri)
        val signer = signer(method)
        val placeholder = ByteArray(signer.signatureWidth(keyPair.public))
        val canonicalization =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        val elements =
            CreationSignatureElements(
                signedInfoMethod = canonicalization,
                referenceUri = uri,
                signatureMethod = method,
                transformUris = emptyList(),
                checkpoint = work.checkpoint,
            )
        val crypto = JcaSignatureCrypto(rsaPolicy, work.checkpoint)
        val digest = resource.digest(crypto, resourceWork)
        val documents = documents()
        val unsignedDocument = XmlDocument(listOf(elements.signature(digest, placeholder)))
        val unsigned = documents.snapshot(unsignedDocument)
        val tree = SignatureTree(unsigned, work)
        val shape = DetachedSignatureParser(tree, operationLimits).parse()
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val signedInfo = DetachedSignatureEngine(tree, canonical, crypto).signedInfo(shape)
        requireFinalCapacity(signedInfo.size)
        documents.serialize(unsignedDocument)
        DetachedPrivateKeyPolicy.require(keyPair.private, method, work.checkpoint)
        val signature = signer.sign(keyPair.private, keyPair.public, signedInfo)
        val serialized =
            documents.serialize(XmlDocument(listOf(elements.signature(digest, signature))))
        verifyFinal(
            xml = serialized,
            publicKey = keyPair.public,
            input =
                DetachedCreationVerificationInput(
                    referenceUri = uri,
                    resource = resource,
                    resourceWork = resourceWork,
                    canonical = canonical,
                    crypto = crypto,
                ),
            documents = documents,
        )
        work.checkpoint()
        return XmlCreatedDetachedSignature(serialized, options, resource.protectedOctets(digest))
    }

    private fun documents(): CreationDocumentSupport =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = XmlIdPolicy(),
            work = work,
        )

    private fun signer(method: SignatureMethod): CreationJca =
        CreationJca(
            policy = rsaPolicy,
            method = method,
            maximumSignatureBytes = operationLimits.maxSignatureBytes,
            maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )

    private fun requireFinalCapacity(signedInfoBytes: Int) {
        if (
            signedInfoBytes.toLong() * CANONICAL_PASSES > operationLimits.maxCanonicalBytes.toLong()
        ) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
    }

    private fun verifyFinal(
        xml: String,
        publicKey: PublicKey,
        input: DetachedCreationVerificationInput,
        documents: CreationDocumentSupport,
    ) {
        val snapshot =
            XmlSnapshot.prepare(xml = xml, limits = documents.generatedXmlLimits(), work = work)
        val tree = SignatureTree(snapshot, work)
        val shape = DetachedSignatureParser(tree, operationLimits).parse()
        if (
            shape.referenceUri != input.referenceUri ||
                !DetachedSignatureEngine(tree, input.canonical, input.crypto)
                    .authenticate(shape, publicKey)
        ) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        val actualDigest = input.resource.digest(input.crypto, input.resourceWork)
        if (!MessageDigest.isEqual(actualDigest, shape.digestValue)) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
    }

    private companion object {
        const val CANONICAL_PASSES: Long = 2L
    }
}
