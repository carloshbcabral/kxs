package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument

/** Reserves complete canonical replay and fixed-width output before private metadata or signing. */
internal class SameDocumentCreationCompletion(
    private val documents: CreationDocumentSupport,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
) {
    fun complete(
        input: SameDocumentSigningInput,
        signer: CreationJca,
        keyPair: KeyPair,
        finalDocument: (ByteArray) -> XmlDocument,
    ): String {
        documents.serialize(input.unsigned.document)
        val signedInfo =
            documents.canonicalSignedInfo(input.unsigned, input.canonical, input.method)
        input.crypto.charge(signedInfo)
        val verificationBytes = input.referenceBytes + signedInfo.size.toLong()
        if (verificationBytes > input.crypto.remainingBytes.toLong()) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        // Reuse the bounded platform-key family policy without touching detached's own route.
        DetachedPrivateKeyPolicy.require(keyPair.private, signatureMethod, work.checkpoint)
        val signature = signer.sign(keyPair.private, keyPair.public, signedInfo)
        val serialized = documents.serialize(finalDocument(signature))
        documents.verifyFinal(
            serialized = serialized,
            publicKey = keyPair.public,
            crypto = input.crypto,
            expectedReferenceCount = input.referenceCount,
        )
        work.checkpoint()
        return serialized
    }
}

/** Long byte sum is bounded by the actual cumulative canonical cap before this value is issued. */
internal data class SameDocumentSigningInput(
    val unsigned: XmlSnapshot,
    val canonical: SignatureCanonicalWork,
    val method: SignatureCanonicalization,
    val referenceBytes: Long,
    val referenceCount: Int,
    val crypto: CreationCanonicalBudget,
)
