package kotlinxmlsigner.internal.signature

import at.asitplus.awesn1.Asn1Exception
import java.util.Collections
import java.util.IdentityHashMap
import kotlinx.coroutines.CancellationException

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
    val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    var current: Throwable? = failure
    var structured: EcdsaFormatException? = null
    while (current != null) {
        if (visited.size >= ECDSA_NATIVE_CAUSE_LIMIT || !visited.add(current)) {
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
