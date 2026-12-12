package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.xml.XmlDocument

/** Operation-confined canonical inputs shared by preflight, signing and final verification. */
internal data class CreationSigningInput<K : Any>(
    val unsigned: XmlSnapshot,
    val canonical: SignatureCanonicalWork,
    val method: SignatureCanonicalization,
    val referenceBytes: Long,
    val crypto: CreationCanonicalBudget<K>,
    val referenceCount: Int = 1,
)

/** Binds preflight and final placement to one prepared set of reference digests. */
internal data class PreparedSignature<K : Any>(
    val input: CreationSigningInput<K>,
    val place: (ByteArray) -> XmlDocument,
)
