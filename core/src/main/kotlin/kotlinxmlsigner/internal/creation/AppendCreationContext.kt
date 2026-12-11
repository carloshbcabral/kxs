package kotlinxmlsigner.internal.creation

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.signatureapi.SignaturePayloadAdmission
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Every snapshot, engine and coverage witness borrows this single operation's work and ledger. */
internal class AppendCreationContext(
    val limits: SignatureVerificationOptions,
    val idPolicy: XmlIdPolicy,
    val work: XmlSelectionWork,
    private val receiptLimits: XmlSignatureReceiptLimits,
    private val workerDispatcher: CoroutineDispatcher,
) {
    val documents =
        CreationDocumentSupport(
            xmlLimits = limits.xml,
            operationLimits = limits.signature,
            idPolicy = idPolicy,
            work = work,
        )
    val ledger =
        AppendCanonicalLedger(
            maximumBytes = limits.signature.maxCanonicalBytes,
            delegate = JcaSignatureCrypto(limits.rsa, work.checkpoint),
            checkpoint = work.checkpoint,
        )
    private val projection =
        CanonicalProjectionBudget(
            limits =
                CanonicalProjectionLimits(
                    maxEvents = receiptLimits.maxReceiptEvents,
                    maxTextCharacters = receiptLimits.maxReceiptTextCharacters,
                    maxWork = receiptLimits.maxReceiptWork,
                ),
            checkpoint = work.checkpoint,
        )

    fun parse(xml: String, isGenerated: Boolean): XmlSnapshot =
        XmlSnapshot.prepare(
            xml = xml,
            idPolicy = idPolicy,
            limits = if (isGenerated) documents.generatedXmlLimits() else limits.xml,
            work = work,
        )

    fun evaluate(
        snapshot: XmlSnapshot,
        signature: XmlNodeKey,
        signatures: List<XmlNodeKey>,
        key: PublicKey,
        requirement: XmlPayloadRequirement? = null,
    ): AppendSignatureEvaluation {
        work.checkpoint()
        val tree = SignatureTree(snapshot, work)
        val shape = SignatureShapeParser(tree, limits.signature).parse(signature)
        AppendSignatureProfile(snapshot, work).requireShape(shape, signatures)
        val payload = requirement?.let { SignatureLocationLookup(snapshot, work).find(it.location) }
        val request = payload?.let { selectedPayload ->
            SignatureProjectionRequest(selectedPayload, requirement.referenceIndex, projection)
        }
        val before = ledger.spent
        val result =
            SignatureVerificationEngine(
                    tree = tree,
                    limits = limits.signature.copy(maxCanonicalBytes = ledger.allowance),
                    xmlOutputLimit = limits.xml.maxOutputBytes,
                    crypto = ledger,
                    projection = request,
                )
                .verify(signature, key)
        requireAppendIntegrity(result)
        if (requirement != null) {
            SignaturePayloadAdmission(
                    snapshot = snapshot,
                    work = work,
                    receiptLimits = receiptLimits,
                    workerDispatcher = workerDispatcher,
                )
                .validateForPreservation(result, requirement, payload)
        }
        return AppendSignatureEvaluation(result, ledger.takeSignedInfo(), ledger.spent - before)
    }
}

internal data class AppendSignatureEvaluation(
    val result: SignatureEngineResult,
    val signedInfo: ByteArray,
    val canonicalBytes: Long,
)
