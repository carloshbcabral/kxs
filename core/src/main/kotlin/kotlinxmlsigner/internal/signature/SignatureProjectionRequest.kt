package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Explicit witness reference; no implicit first-matching receipt or caller-owned observer. */
internal data class SignatureProjectionRequest(
    val target: XmlNodeKey,
    val referenceIndex: Int,
    val budget: CanonicalProjectionBudget,
) {
    init {
        require(referenceIndex >= 0) { "referenceIndex must be non-negative." }
    }
}
