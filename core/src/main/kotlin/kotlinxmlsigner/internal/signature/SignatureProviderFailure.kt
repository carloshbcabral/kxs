package kotlinxmlsigner.internal.signature

import kotlin.coroutines.cancellation.CancellationException

private const val MAX_PROVIDER_CAUSES: Int = 32

/**
 * Bounded, identity-based inspection; cycles/excess fail as provider errors, never invalid data.
 */
internal fun rethrowProviderAbort(failure: Throwable): Unit {
    val visited = CauseHistory(MAX_PROVIDER_CAUSES)
    var current: Throwable? = failure
    while (current != null) {
        if (!visited.enter(current)) {
            rejectSignature(SignatureRejection.PROVIDER_FAILURE)
        }
        when (current) {
            is CancellationException -> throw current
            is Error -> throw current
            else -> current = providerCause(current)
        }
    }
}

/** A provider-supplied Throwable accessor cannot export an arbitrary runtime failure message. */
private fun providerCause(failure: Throwable): Throwable? =
    try {
        failure.cause
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: RuntimeException) {
        rejectSignature(SignatureRejection.PROVIDER_FAILURE)
    }
