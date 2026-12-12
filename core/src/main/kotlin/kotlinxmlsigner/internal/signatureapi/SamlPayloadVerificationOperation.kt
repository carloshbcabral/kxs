package kotlinxmlsigner.internal.signatureapi

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlSignatureAssessments
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.saml.SamlAssertionTrust
import kotlinxmlsigner.internal.saml.SamlElementSignature
import kotlinxmlsigner.internal.saml.SamlSignatureElement
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.VerificationOperations
import kotlinxmlsigner.internal.signature.rejectSignature

private val samlIdPolicy =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "ID")),
    )

/**
 * Shares snapshot ownership, per-operation budgets, and protected payload admission with XMLDSig.
 */
internal class SamlPayloadVerificationOperation<K : Any>(
    private val options: SignatureVerificationOptions,
    private val workerDispatcher: CoroutineDispatcher,
    private val createCrypto: (checkpoint: () -> Unit) -> VerificationOperations<K>,
) {
    suspend fun check(
        xml: String,
        requirement: XmlPayloadRequirement,
        trust: SamlAssertionTrust<K>,
        kind: SamlSignatureElement,
    ): SamlPayloadVerification =
        withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val result =
                try {
                    verify(
                        xml = xml,
                        requirement = requirement,
                        trust = trust,
                        kind = kind,
                        checkpoint = checkpoint,
                    )
                } catch (failure: XmlProcessingException) {
                    samlRejection(SignatureFailure.Xml(failure.reason))
                } catch (failure: XmlReferenceException) {
                    samlRejection(SignatureFailure.Reference(failure.reason))
                } catch (failure: SignatureOperationException) {
                    samlRejection(SignatureFailure.Shape(failure.reason))
                } catch (failure: CanonicalProjectionException) {
                    samlRejection(SignatureFailure.Projection(failure.reason))
                }
            checkpoint()
            result
        }

    private suspend fun verify(
        xml: String,
        requirement: XmlPayloadRequirement,
        trust: SamlAssertionTrust<K>,
        kind: SamlSignatureElement,
        checkpoint: () -> Unit,
    ): SamlPayloadVerification {
        if (requirement.referenceIndex != 0) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        val work = XmlSelectionWork(options.reference, checkpoint)
        val inputs = SignatureVerificationInputs(options, work)
        inputs.check(requirement, XmlSignatureSelection.Unique)
        val snapshot =
            XmlSnapshot.prepare(
                xml = xml,
                idPolicy = inputs.idPolicy(samlIdPolicy),
                limits = options.xml,
                work = work,
            )
        val owner =
            SignatureLocationLookup(snapshot, work).find(requirement.location)
                ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        val tree = SignatureTree(snapshot, work)
        val engine =
            SignatureVerificationEngine(
                tree = tree,
                limits = options.signature,
                xmlOutputLimit = options.xml.maxOutputBytes,
                crypto = createCrypto(checkpoint),
                projection =
                    SignatureProjectionRequest(
                        target = owner,
                        referenceIndex = 0,
                        budget = CanonicalProjectionBudget(options.projection, checkpoint),
                    ),
            )
        val verification = SamlElementSignature(tree, engine).verify(owner, kind, trust)
        val result = verification.result
        val admission =
            SignaturePayloadAdmission(
                    snapshot = snapshot,
                    work = work,
                    receiptLimits = options.receipt,
                    workerDispatcher = workerDispatcher,
                )
                .check(result, requirement, verification.authenticatedElement)
        checkpoint()
        return SamlPayloadVerification(
            verification =
                XmlSignatureChecked(
                    signature = SignaturePublicMapping.state(result.signatureState),
                    integrity = SignaturePublicMapping.state(result.integrityState),
                    references =
                        listOf(
                            SignaturePublicMapping.reference(result.references.single(), index = 0),
                        ),
                    coverage = admission.coverage,
                    payload = admission.payload,
                    assessments = XmlSignatureAssessments(),
                ),
            trustedKeyIndex = verification.trustedKeyIndex.takeIf { admission.payload != null },
        )
    }
}

internal data class SamlPayloadVerification(
    val verification: XmlSignatureVerification,
    val trustedKeyIndex: Int?,
)

private fun samlRejection(failure: SignatureFailure): SamlPayloadVerification =
    SamlPayloadVerification(
        verification = XmlSignatureRejected(SignaturePublicMapping.failure(failure)),
        trustedKeyIndex = null,
    )
