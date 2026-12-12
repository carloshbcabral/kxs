package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

/** Bounded XML-only enveloping creation with no resolver, provider or private-key export. */
internal class EnvelopingCreationEngine(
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

    fun create(xml: String, objectId: String, keyPair: KeyPair): String {
        val signer =
            CreationJca(
                policy = rsaPolicy,
                method = signatureMethod,
                maximumSignatureBytes = operationLimits.maxSignatureBytes,
                maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
                checkpoint = work.checkpoint,
            )
        val prepared =
            preparation.enveloping(xml, objectId) { signer.signatureWidth(keyPair.public) }
        return preparation.documents.complete(
            input = prepared.input,
            publicKey = keyPair.public,
            sign = { signer.sign(keyPair.private, keyPair.public, it) },
            finalDocument = prepared.place,
        )
    }
}
