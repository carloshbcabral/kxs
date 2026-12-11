package kotlinxmlsigner.evidence.timestamp

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Bounded DER encoding and strict decoding of version 1 RFC 3161 requests for SHA-256/384/512.
 *
 * SHA2 parameters are emitted absent; decoding also accepts native-validated NULL parameters.
 * certReq=false is omitted and an explicitly encoded DEFAULT FALSE is rejected. Request extensions,
 * other algorithms and versions are rejected explicitly. No response/token validation, hashing,
 * random generation, key operation, provider registration, resource access or transport occurs.
 *
 * Native codec and schema work run on [workerDispatcher], which must provide worker execution when
 * called from Android Main. Native synchronous calls have cancellation checks at their boundaries;
 * library-owned traversal also checks cancellation. No operation scope, parser or buffer is
 * retained.
 */
public class TimestampRequestCodec(
    private val limits: TimestampRequestLimits = TimestampRequestLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Encodes one caller-owned request model. The returned complete DER array belongs to the
     * caller. A supplied nonce is preserved as an integer value; this method never generates or
     * drops it.
     *
     * @throws TimestampRequestException if the model, profile or an applicable budget is rejected.
     * @throws kotlinx.coroutines.CancellationException if the caller cancels the operation.
     */
    public suspend fun encode(request: TimestampRequest): ByteArray =
        withContext(workerDispatcher) {
            val context = coroutineContext
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            RequestDerEncoder.encode(request, limits, checkpoint).also { checkpoint() }
        }

    /**
     * Decodes exactly one complete DER request and returns a detached immutable model.
     *
     * The bounded input is copied before worker suspension. No suffix, concatenated object, unknown
     * field, unsupported extension or explicit DEFAULT FALSE is accepted. Native DER envelope and
     * field-scalar checks remain distinct from profile normalization of SHA2 NULL/absent
     * parameters.
     *
     * @throws TimestampRequestException if DER, schema, profile or an applicable budget is
     *   rejected.
     * @throws kotlinx.coroutines.CancellationException if the caller cancels the operation.
     */
    public suspend fun decode(encoded: ByteArray): TimestampRequest {
        currentCoroutineContext().ensureActive()
        if (encoded.size > limits.maxInputBytes) {
            rejectRequest(TimestampRequestRejection.INPUT_LIMIT)
        }
        val owned = encoded.copyOf()
        return withContext(workerDispatcher) {
            val context = coroutineContext
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            RequestDerDecoder.decode(owned, limits, checkpoint).also { checkpoint() }
        }
    }
}
