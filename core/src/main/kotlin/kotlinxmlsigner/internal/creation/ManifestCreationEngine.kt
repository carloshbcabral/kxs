package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlManifestSignatureOptions
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs

/**
 * Generates each dependency once, reserves replay, and publishes only a verified final signature.
 */
internal class ManifestCreationEngine(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val inputs: SignatureVerificationInputs,
) {
    private val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(xml: String, keyPair: KeyPair, options: XmlManifestSignatureOptions): String {
        val source =
            XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
        documents.requireUnsigned(source)
        val plan = ManifestCreationPreflight(operationLimits, work, inputs).resolve(source, options)
        val method = SignatureMethod.fromUri(options.signatureAlgorithm.uri)
        val builder = ManifestCreationDocuments(documents, work, method)
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = operationLimits.maxCanonicalBytes,
                delegate = JcaSignatureCrypto(rsaPolicy, work.checkpoint),
                checkpoint = work.checkpoint,
            )
        val content =
            builder.prepare(source = source, plan = plan, canonical = canonical, crypto = crypto)
        val signer = signer(method)
        val preview =
            builder.document(source, content, ByteArray(signer.signatureWidth(keyPair.public)))
        documents.serialize(preview)
        val signedInfo =
            documents.canonicalSignedInfo(
                documents.snapshot(preview),
                canonical,
                builder.signedInfoMethod,
            )
        crypto.charge(signedInfo)
        if (content.replay.bytes + signedInfo.size.toLong() > crypto.remainingBytes) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        DetachedPrivateKeyPolicy.require(keyPair.private, method, work.checkpoint)
        val signature = signer.sign(keyPair.private, keyPair.public, signedInfo)
        val xmlResult = documents.serialize(builder.document(source, content, signature))
        documents.verifyManifestFinal(
            serialized = xmlResult,
            publicKey = keyPair.public,
            crypto = crypto,
            manifestLimits = options.manifestLimits,
            expected =
                ManifestReferenceOrder(
                    directUris = content.expectedDirectUris,
                    childUris = content.replay.childUris,
                ),
        )
        work.checkpoint()
        return xmlResult
    }

    private fun signer(method: SignatureMethod): CreationJca =
        CreationJca(
            policy = rsaPolicy,
            method = method,
            maximumSignatureBytes = operationLimits.maxSignatureBytes,
            maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )
}
