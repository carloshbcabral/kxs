package kotlinxmlsigner.internal.signature

import java.security.PublicKey
import kotlinxmlsigner.internal.reference.XmlNodeSelection

/** Canonicalizes SignedInfo once and verifies it with a single key or an ordered configured set. */
internal class SignatureValueVerification(
    private val tree: SignatureTree,
    private val crypto: SignatureCrypto,
) {
    fun verify(
        shape: SignatureShape,
        key: PublicKey,
        work: SignatureCanonicalWork,
    ): Boolean = verifyValue(shape, key, canonicalSignedInfo(shape, work))

    fun select(
        shape: SignatureShape,
        keys: List<PublicKey>,
        work: SignatureCanonicalWork,
    ): Int? {
        val canonical = canonicalSignedInfo(shape, work)
        for ((index, key) in keys.withIndex()) {
            tree.work.checkpoint()
            if (verifyCompatibleKey(shape, key, canonical)) {
                return index
            }
        }
        return null
    }

    private fun canonicalSignedInfo(
        shape: SignatureShape,
        work: SignatureCanonicalWork,
    ): ByteArray =
        work.write(
            selection =
                XmlNodeSelection.Builder(tree.snapshot, tree.work)
                    .includeSubtree(shape.signedInfo)
                    .build(shape.signedInfo),
            method = shape.canonicalization,
            isSignedInfo = true,
        )

    private fun verifyCompatibleKey(
        shape: SignatureShape,
        key: PublicKey,
        canonical: ByteArray,
    ): Boolean =
        try {
            verifyValue(shape, key, canonical)
        } catch (failure: SignatureOperationException) {
            if (failure.reason in incompatibleKeyReasons) false else throw failure
        }

    private fun verifyValue(shape: SignatureShape, key: PublicKey, canonical: ByteArray): Boolean {
        val isValid =
            crypto.verify(
                key = key,
                signedInfo = canonical,
                signatureValue = shape.signatureValue,
                method = shape.method,
            )
        tree.work.checkpoint()
        return isValid
    }

    private companion object {
        val incompatibleKeyReasons: Set<SignatureRejection> =
            setOf(
                SignatureRejection.KEY_TYPE,
                SignatureRejection.KEY_SIZE,
                SignatureRejection.SIGNATURE_WIDTH,
            )
    }
}
