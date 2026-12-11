package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.xml.XmlSnapshot

/** Operation-confined canonical inputs shared by preflight, signing and final verification. */
internal data class CreationSigningInput(
    val unsigned: XmlSnapshot,
    val canonical: SignatureCanonicalWork,
    val method: SignatureCanonicalization,
    val referenceBytes: Int,
    val crypto: CreationCanonicalBudget,
)
