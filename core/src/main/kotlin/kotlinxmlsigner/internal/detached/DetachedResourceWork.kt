package kotlinxmlsigner.internal.detached

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlDetachedResourceRequest
import kotlinxmlsigner.XmlDetachedResourceResolver
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

/** Resource accounting belongs outside the closed same-document post-snapshot kernel. */
internal class DetachedResourceWork(
    private val limits: XmlDetachedResourceLimits,
    private val referenceMaximum: Int,
    val checkpoint: () -> Unit,
) {
    private var remainingDigestBytes: Long = limits.maxDigestBytes
    private var remainingCalls: Int = limits.maxResolverCalls

    fun requireCapacity(size: Int, digestPasses: Int) {
        checkpoint()
        if (size > limits.maxResourceBytes) rejectSignature(SignatureRejection.RESOURCE_BYTES_LIMIT)
        if (size > referenceMaximum) rejectSignature(SignatureRejection.REFERENCE_BYTES_LIMIT)
        if (size.toLong() * digestPasses > remainingDigestBytes) {
            rejectSignature(SignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT)
        }
    }

    fun chargeDigest(size: Int) {
        checkpoint()
        if (size.toLong() > remainingDigestBytes) {
            rejectSignature(SignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT)
        }
        remainingDigestBytes -= size.toLong()
    }

    suspend fun resolve(
        referenceUri: String,
        resolver: XmlDetachedResourceResolver,
    ): OpaqueExternalResourceSnapshot {
        checkpoint()
        if (remainingCalls == 0) rejectSignature(SignatureRejection.RESOURCE_RESOLVER_CALL_LIMIT)
        remainingCalls--
        val maximum =
            minOf(
                    a = limits.maxResourceBytes.toLong(),
                    b = referenceMaximum.toLong(),
                    c = remainingDigestBytes,
                )
                .toInt()
        val borrowed = callResolver(resolver, XmlDetachedResourceRequest(referenceUri, maximum))
        checkpoint()
        if (borrowed == null) rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        return OpaqueExternalResourceSnapshot.capture(
            referenceUri = referenceUri,
            borrowed = borrowed,
            work = this,
            digestPasses = 1,
        )
    }

    // The only arbitrary application call is confined to this boundary; no XML or digest work is
    // inside it. Preserve cancellation/fatal causes and never retain its exception or message.
    @Suppress("TooGenericExceptionCaught")
    private suspend fun callResolver(
        resolver: XmlDetachedResourceResolver,
        request: XmlDetachedResourceRequest,
    ): ByteArray? =
        try {
            resolver.resolve(request)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.RESOURCE_RESOLUTION_FAILURE)
        }
}
