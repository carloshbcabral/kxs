package kotlinxmlsigner.internal.crypto

import kotlinxmlsigner.internal.signature.EcdsaFormatException
import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

/** RSA signatures have the exact modulus width. ECDSA requires two canonical in-range scalars. */
internal fun PublicKeyShape.acceptsSignature(
    signature: ByteArray,
    checkpoint: () -> Unit,
): Boolean {
    val selected = curve ?: return signature.size == width
    return try {
        val raw = EcdsaSignatureFormat.toXml(signature, selected, checkpoint = checkpoint)
        EcdsaSignatureFormat.toDer(raw, selected, checkpoint = checkpoint).contentEquals(signature)
    } catch (failure: EcdsaFormatException) {
        rethrowProviderAbort(failure)
        if (failure.reason == EcdsaFormatRejection.NATIVE_FAILURE) {
            rejectSignature(SignatureRejection.PROVIDER_FAILURE)
        }
        false
    }
}
