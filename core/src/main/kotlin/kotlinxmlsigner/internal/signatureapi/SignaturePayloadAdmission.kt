package kotlinxmlsigner.internal.signatureapi

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadCoverageWitness
import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.payload.CoroutinePayloadReadWorker
import kotlinxmlsigner.internal.payload.PayloadReadContext
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** One operation's admission factory; all source/receipt work runs on the borrowed worker. */
internal class SignaturePayloadAdmission(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val receiptLimits: XmlSignatureReceiptLimits,
    private val workerDispatcher: CoroutineDispatcher,
) {
    suspend fun check(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        payloadKey: XmlNodeKey?,
    ): SignaturePayloadAdmissionResult =
        withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            context.ensureActive()
            work.checkpoint()
            val checked = guarded(result, requirement, payloadKey)
            context.ensureActive()
            work.checkpoint()
            checked
        }

    private suspend fun guarded(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        payloadKey: XmlNodeKey?,
    ): SignaturePayloadAdmissionResult =
        try {
            val admitted =
                PayloadAdmissionValidator(snapshot, work, receiptLimits)
                    .validate(result, requirement, payloadKey)
            if (admitted != null) {
                issue(admitted, requirement)
            } else {
                SignaturePayloadAdmissionResult(
                    XmlPayloadCoverage(XmlPayloadCoverageState.NOT_EVALUATED, null, null),
                    null,
                )
            }
        } catch (failure: PayloadCoverageException) {
            mismatchingPayload(XmlSignatureFailure.Coverage(failure.reason))
        } catch (failure: XmlReferenceException) {
            mismatchingPayload(
                SignaturePublicMapping.failure(SignatureFailure.Reference(failure.reason)),
            )
        } catch (failure: XmlProcessingException) {
            mismatchingPayload(SignaturePublicMapping.failure(SignatureFailure.Xml(failure.reason)))
        } catch (failure: CanonicalProjectionException) {
            mismatchingPayload(
                SignaturePublicMapping.failure(SignatureFailure.Projection(failure.reason)),
            )
        } catch (failure: XmlPayloadReadException) {
            mismatchingPayload(XmlSignatureFailure.Receipt(failure.reason))
        }

    private suspend fun issue(
        admitted: ValidatedPayload,
        requirement: XmlPayloadRequirement,
    ): SignaturePayloadAdmissionResult {
        val witness = admitted.witness
        val reads =
            PayloadReadContext(
                snapshot = snapshot,
                worker = CoroutinePayloadReadWorker(workerDispatcher),
                receiptLimits = receiptLimits,
                commentsPolicy = requirement.comments,
            )
        return reads.read { query ->
            val root = reads.element(witness.root, query)
            val removed = admitted.excluded?.let { reads.location(it, query) }
            witness.canonicalization.inclusivePrefixes?.let { prefixes ->
                query.step(prefixes.size.toLong())
                for (prefix in prefixes) query.step(prefix.length.toLong())
            }
            val method = SignaturePublicMapping.canonicalization(witness.canonicalization)
            val selected =
                XmlPayloadCoverageWitness(
                    referenceIndex = requirement.referenceIndex,
                    canonicalization = method,
                    observedLocation = root.observedLocation,
                    excludedOwningSignature = removed,
                )
            SignaturePayloadAdmissionResult(
                coverage = XmlPayloadCoverage(XmlPayloadCoverageState.MATCH, null, selected),
                payload = XmlProtectedPayload(root, requirement.referenceIndex, method),
            )
        }
    }
}
