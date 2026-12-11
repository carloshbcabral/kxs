package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.c14n.rejectProjection
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Keep bounded processing failures typed; an invalid digest never becomes successful coverage. */
internal fun requireAppendIntegrity(result: SignatureEngineResult) {
    for (reference in result.references) requireAppendReference(reference)
    if (
        result.signatureState != SignatureCheckState.VALID ||
            result.integrityState != SignatureCheckState.VALID
    ) {
        rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
    }
}

internal fun requireAppendReference(reference: SignatureReferenceCheck) {
    when (val failure = reference.failure) {
        is SignatureFailure.Shape -> rejectSignature(failure.reason)
        is SignatureFailure.Reference -> rejectReference(failure.reason)
        is SignatureFailure.Xml -> throw XmlProcessingException(failure.reason)
        is SignatureFailure.Projection -> rejectProjection(failure.reason)
        null -> Unit
    }
    if (reference.state != SignatureCheckState.VALID) {
        rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
    }
}
