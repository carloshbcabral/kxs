package kotlinxmlsigner.internal.detached

import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlProtectedOctets
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureFailure

/** One immutable detached check outcome before issuing the public receipt. */
internal data class DetachedCheckOutcome(
    val signature: XmlSignatureCheckState,
    val reference: XmlSignatureCheckState = XmlSignatureCheckState.NOT_EVALUATED,
    val coverage: XmlPayloadCoverageState = XmlPayloadCoverageState.NOT_EVALUATED,
    val failure: XmlSignatureFailure? = null,
    val payload: XmlProtectedOctets? = null,
)

/** Exact application identity and admitted snapshot, without changing public result properties. */
internal data class DetachedCheckedResource(
    val referenceUri: String,
    val requiredReferenceUri: String,
    val payload: XmlProtectedOctets?,
)
