package kotlinxmlsigner.internal.detached

import java.security.PublicKey
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureTree

/**
 * Pure authentication over the signature snapshot; no resolver or external I/O is reachable here.
 */
internal class DetachedSignatureEngine(
    private val tree: SignatureTree,
    private val canonical: SignatureCanonicalWork,
    private val crypto: SignatureCrypto,
) {
    fun signedInfo(shape: DetachedSignatureShape): ByteArray {
        val selection =
            XmlNodeSelection.Builder(tree.snapshot, tree.work)
                .includeSubtree(shape.signedInfo)
                .build(shape.signedInfo)
        return canonical.write(selection, shape.canonicalization, isSignedInfo = true)
    }

    fun authenticate(shape: DetachedSignatureShape, key: PublicKey): Boolean {
        val bytes = signedInfo(shape)
        val isValid =
            crypto.verify(
                key = key,
                signedInfo = bytes,
                signatureValue = shape.signatureValue,
                method = shape.method,
            )
        tree.work.checkpoint()
        return isValid
    }
}
