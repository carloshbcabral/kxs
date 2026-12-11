package kotlinxmlsigner.internal.signatureapi

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadCoverageWitness
import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.payload.PayloadReadContext
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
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

    private fun hasValidIntegrity(result: SignatureEngineResult): Boolean {
        if (
            result.signatureState != SignatureCheckState.VALID ||
                result.integrityState != SignatureCheckState.VALID ||
                result.manifest?.let { it.state != SignatureCheckState.VALID } == true
        ) {
            return false
        }
        return result.references.all { reference ->
            work.selectionVisit()
            reference.state == SignatureCheckState.VALID
        }
    }

    private suspend fun guarded(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        payloadKey: XmlNodeKey?,
    ): SignaturePayloadAdmissionResult =
        try {
            if (hasValidIntegrity(result)) {
                admit(result, requirement, payloadKey)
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

    private suspend fun admit(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        key: XmlNodeKey?,
    ): SignaturePayloadAdmissionResult {
        val admitted = validate(result, requirement, key)
        return issue(admitted.witness, requirement, admitted.excluded)
    }

    /** Reuses every coverage guard without issuing a payload or starting another read budget. */
    fun validateForPreservation(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        payloadKey: XmlNodeKey?,
    ) {
        work.checkpoint()
        if (!hasValidIntegrity(result)) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        validate(result, requirement, payloadKey)
        work.checkpoint()
    }

    private fun validate(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        key: XmlNodeKey?,
    ): PreservedPayloadAdmission {
        val payloadKey = key ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.LOCATION_MISMATCH)
        if (SignatureLocationLookup(snapshot, work).find(requirement.location) != payloadKey) {
            rejectPayloadCoverage(XmlPayloadCoverageRejection.LOCATION_MISMATCH)
        }
        val witness =
            admissionWitness(
                snapshot = snapshot,
                result = result,
                referenceIndex = requirement.referenceIndex,
                payloadKey = payloadKey,
                work = work,
            )
        val excluded =
            AdmissionOwnedSignature(snapshot, work)
                .excludedOwner(
                    result = result,
                    witness = witness,
                    payloadKey = payloadKey,
                    policy = requirement.owningSignatureExclusion,
                )
        AdmissionSourceCoverage(
                snapshot = snapshot,
                work = work,
                witness = witness,
                payloadKey = payloadKey,
                excludedOwner = excluded,
            )
            .check(requirement.comments)
        AdmissionProjectionGuard(snapshot, work, witness).check(payloadKey, excluded)
        AdmissionNamespaceRequirements(
                snapshot = snapshot,
                work = work,
                witness = witness,
                payloadKey = payloadKey,
                limits = receiptLimits,
            )
            .check(requirement)
        return PreservedPayloadAdmission(witness, excluded)
    }

    private suspend fun issue(
        witness: AdmissionReceiptWitness,
        requirement: XmlPayloadRequirement,
        excluded: XmlNodeKey?,
    ): SignaturePayloadAdmissionResult {
        val reads =
            PayloadReadContext(
                snapshot = snapshot,
                workerDispatcher = workerDispatcher,
                receiptLimits = receiptLimits,
                commentsPolicy = requirement.comments,
            )
        return reads.read { query ->
            val root = reads.element(witness.root, query)
            val removed = excluded?.let { reads.location(it, query) }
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

private data class PreservedPayloadAdmission(
    val witness: AdmissionReceiptWitness,
    val excluded: XmlNodeKey?,
)
