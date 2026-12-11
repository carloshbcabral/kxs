package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.detached.DetachedResourceWork
import kotlinxmlsigner.internal.detached.OpaqueExternalResourceSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork

/** Shared resource and both independent operation budgets for the final serialized check. */
internal data class DetachedCreationVerificationInput(
    val referenceUri: String,
    val resource: OpaqueExternalResourceSnapshot,
    val resourceWork: DetachedResourceWork,
    val canonical: SignatureCanonicalWork,
    val crypto: JcaSignatureCrypto,
)
