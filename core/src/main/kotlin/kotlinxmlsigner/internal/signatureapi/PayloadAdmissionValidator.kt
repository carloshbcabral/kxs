package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

/**
 * Internal control flow contains only a closed safe reason and is not exposed as a native cause.
 */
internal class PayloadCoverageException(val reason: XmlPayloadCoverageRejection) :
    IllegalArgumentException("Required payload coverage did not match.")

internal fun rejectPayloadCoverage(reason: XmlPayloadCoverageRejection): Nothing =
    throw PayloadCoverageException(reason)

/** A single reference and the exact owner, if removed, on the checked snapshot. */
internal data class ValidatedPayload(
    val witness: AdmissionReceiptWitness,
    val excluded: XmlNodeKey?,
)

/** Shared verification and preservation checks. Never opens a read budget or issues a view. */
internal class PayloadAdmissionValidator(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val receiptLimits: XmlSignatureReceiptLimits,
) {
    /** Null means integrity was not established. Coverage failures retain their typed reasons. */
    fun validate(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        payloadKey: XmlNodeKey?,
    ): ValidatedPayload? =
        if (hasValidIntegrity(result)) {
            requireCoverage(result, requirement, payloadKey)
        } else {
            null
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
        requireCoverage(result, requirement, payloadKey)
        work.checkpoint()
    }

    private fun requireCoverage(
        result: SignatureEngineResult,
        requirement: XmlPayloadRequirement,
        key: XmlNodeKey?,
    ): ValidatedPayload {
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
        return ValidatedPayload(witness, excluded)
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
}
