package kotlinxmlsigner.internal.soap

import java.security.PublicKey
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** A same-header token matched to a caller-pinned certificate, awaiting XMLDSig coverage. */
internal class SoapX509Token(
    private val snapshot: XmlSnapshot,
    private val signature: XmlNodeKey,
    val part: SoapPart,
    val verificationKey: PublicKey,
) {
    /** Requires an unambiguous whole-token reference before calling the signature provider. */
    fun requireReference(shape: SignatureShape) {
        val reference =
            shape.references.singleOrNull { it.uri == "#${part.id}" }
                ?: rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        if (shape.signature != signature || reference.type != null) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        val canonicalization = reference.transforms.singleOrNull()?.canonicalization
        if (
            canonicalization?.uri != SignatureAlgorithms.EXCLUSIVE ||
                canonicalization.inclusivePrefixes != emptySet<String>()
        ) {
            rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
        }
    }

    /** Consume only the result of checking this signature with [verificationKey]. */
    fun requireCoverage(result: SignatureEngineResult) {
        requireReference(result.shape)
        val selection =
            result.references.singleOrNull { it.reference.uri == "#${part.id}" }?.selection
        if (
            result.integrityState != SignatureCheckState.VALID ||
                selection?.snapshot !== snapshot ||
                selection.targetKey != part.node
        ) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
    }
}
