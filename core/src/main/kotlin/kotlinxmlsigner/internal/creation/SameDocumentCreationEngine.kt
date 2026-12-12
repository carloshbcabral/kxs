package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs

/** One owned XML source, explicit bounded local targets and one final all-reference signature. */
internal class SameDocumentCreationEngine(
    xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val inputs: SignatureVerificationInputs,
) {
    private val preparation =
        SameDocumentPreparation(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(xml: String, keyPair: KeyPair, options: XmlSameDocumentSignatureOptions): String =
        sign(preparation.direct(xml, options.targets, inputs), keyPair, options.signatureAlgorithm)

    fun createSelected(
        xml: String,
        keyPair: KeyPair,
        algorithm: XmlSignatureAlgorithm,
        select: (XmlSnapshot) -> SameDocumentCreationPlan,
    ): String = sign(preparation.selected(xml, select), keyPair, algorithm)

    private fun sign(
        selection: SameDocumentSelection,
        keyPair: KeyPair,
        algorithm: XmlSignatureAlgorithm,
    ): String {
        val signatureMethod = SignatureMethod.fromUri(algorithm.uri)
        val signer = signer(signatureMethod)
        val prepared =
            preparation.prepare(
                selection = selection,
                signatureMethod = signatureMethod,
                signatureWidth = signer.signatureWidth(keyPair.public),
                operations = JcaSignatureCrypto(rsaPolicy, work.checkpoint),
            )
        return preparation.documents.complete(
            input = prepared.input,
            publicKey = keyPair.public,
            sign = { signedInfo ->
                DetachedPrivateKeyPolicy.require(keyPair.private, signatureMethod, work.checkpoint)
                signer.sign(keyPair.private, keyPair.public, signedInfo)
            },
            finalDocument = prepared.place,
        )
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
