package kotlinxmlsigner.internal.signature

import at.asitplus.awesn1.Asn1Exception
import kotlin.coroutines.cancellation.CancellationException

private const val ECDSA_NATIVE_CAUSE_LIMIT: Int = 64

/**
 * Catch only native domain/argument failures; never convert cancellation or fatal failure to data.
 */
internal inline fun <T> ecdsaFormatNative(
    reason: EcdsaFormatRejection,
    operation: () -> T,
): T =
    try {
        operation()
    } catch (failure: Asn1Exception) {
        rejectEcdsaNativeFailure(failure, reason)
    } catch (failure: IllegalArgumentException) {
        rejectEcdsaNativeFailure(failure, reason)
    }

/** Bounded identity inspection preserves nested aborts and structured format failures. */
internal fun rejectEcdsaNativeFailure(
    failure: Throwable,
    reason: EcdsaFormatRejection,
): Nothing {
    val visited = CauseHistory(ECDSA_NATIVE_CAUSE_LIMIT)
    var current: Throwable? = failure
    var structured: EcdsaFormatException? = null
    while (current != null) {
        if (!visited.enter(current)) {
            rejectEcdsaFormat(EcdsaFormatRejection.NATIVE_FAILURE)
        }
        when (current) {
            is Error,
            is CancellationException -> throw current
            is EcdsaFormatException -> if (structured == null) structured = current
            else -> Unit
        }
        current = current.cause
    }
    if (structured != null) throw structured
    rejectEcdsaFormat(reason)
}
