package kotlinxmlsigner.internal.detached

import java.security.PrivateKey
import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

/** Detached-only family check after reservations; the explicit method remains authoritative. */
internal object DetachedPrivateKeyPolicy {
    fun require(key: PrivateKey, method: SignatureMethod, checkpoint: () -> Unit) {
        checkpoint()
        val algorithm = algorithm(key)
        checkpoint()
        val expected = if (method.isEcdsa) "EC" else "RSA"
        if (!algorithm.equals(expected, ignoreCase = true)) {
            rejectSignature(SignatureRejection.KEY_TYPE)
        }
    }

    // Only the caller-owned key metadata getter is inside this exception boundary. No private
    // encoding is requested. Preserve cancellation/fatal causes without retaining native text.
    @Suppress("TooGenericExceptionCaught")
    private fun algorithm(key: PrivateKey): String? =
        try {
            key.algorithm
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
}
