package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionReceipt
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection

internal enum class SignatureCheckState {
    VALID,
    INVALID,
    NOT_EVALUATED,
}

/** Typed failure domains retain no raw exception, source content or native provider cause. */
internal sealed interface SignatureFailure {
    data class Shape(val reason: SignatureRejection) : SignatureFailure

    data class Reference(val reason: XmlReferenceRejection) : SignatureFailure

    data class Xml(val reason: XmlRejection) : SignatureFailure

    data class Projection(val reason: CanonicalProjectionRejection) : SignatureFailure
}

internal data class SignatureReferenceCheck(
    val reference: SignatureReference,
    val state: SignatureCheckState,
    val selection: XmlNodeSelection? = null,
    val canonicalization: SignatureCanonicalization? = null,
    val failure: SignatureFailure? = null,
    val projection: CanonicalProjectionReceipt? = null,
)
