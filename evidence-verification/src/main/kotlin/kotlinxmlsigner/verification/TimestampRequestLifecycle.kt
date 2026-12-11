package kotlinxmlsigner.verification

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec
import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection

private const val TS_EXACT_BYTES: Int = 54
private const val TS_SHORT_BYTES: Int = 53

internal object TimestampRequestLifecycle {
    suspend fun results(): List<TimestampProbeResult> {
        val operations =
            listOf<Pair<String, suspend () -> Unit>>(
                "R068" to { modelOwnership() },
                "R069" to ::outputOwnership,
                "R070" to ::decodeOwnership,
                "R071" to ::canceledEncode,
                "R072" to ::canceledDecode,
                "R073" to ::workerIsolation,
                "R074" to ::exactBoundary,
                "R075" to ::safeDiagnostics,
            )
        return operations.map { (id, operation) -> timestampObserve(id, operation) }
    }

    private fun modelOwnership(): Unit {
        val digest = TS_DIGEST_256.hexToByteArray()
        val nonce = "80".hexToByteArray()
        val request =
            TimestampRequest(
                algorithm = TimestampProbeFields().algorithm,
                digest = digest,
                nonce = nonce,
            )
        digest.fill(1)
        nonce.fill(1)
        timestampAssertFields(request, TimestampProbeFields(nonceHex = "80"))
        request.digest.fill(1)
        checkNotNull(request.nonce).fill(1)
        timestampAssertFields(request, TimestampProbeFields(nonceHex = "80"))
    }

    private suspend fun outputOwnership(): Unit {
        val codec = TimestampRequestCodec()
        val first = codec.encode(sampleModel())
        first.fill(0)
        val second = codec.encode(sampleModel())
        check(second.contentEquals(sampleWire())) { "Timestamp output ownership failed." }
        timestampAssertFields(codec.decode(second), TimestampProbeFields())
    }

    private suspend fun decodeOwnership(): Unit {
        val source = sampleWire()
        val hasMutation = AtomicBoolean()
        val dispatcher =
            TimestampProbeDispatcher(
                onDispatch = {
                    source.fill(0)
                    hasMutation.set(true)
                },
            )
        val decoded = TimestampRequestCodec(workerDispatcher = dispatcher).decode(source)
        check(hasMutation.get()) { "Timestamp decode ownership callback was not reached." }
        timestampAssertFields(decoded, TimestampProbeFields())
        source.fill(1)
        timestampAssertFields(decoded, TimestampProbeFields())
    }

    private suspend fun canceledEncode(): Unit = coroutineScope {
        val hasOutput = AtomicBoolean()
        val hasStarted = AtomicBoolean()
        val operation = async {
            currentCoroutineContext().job.cancel()
            hasStarted.set(true)
            TimestampRequestCodec().encode(sampleModel())
            hasOutput.set(true)
        }
        operation.join()
        check(hasStarted.get() && operation.isCancelled && !hasOutput.get()) {
            "Timestamp encoder did not propagate pre-cancellation."
        }
    }

    private suspend fun canceledDecode(): Unit = coroutineScope {
        val hasOutput = AtomicBoolean()
        val hasStarted = AtomicBoolean()
        val operation = async {
            currentCoroutineContext().job.cancel()
            hasStarted.set(true)
            TimestampRequestCodec().decode(sampleWire())
            hasOutput.set(true)
        }
        operation.join()
        check(hasStarted.get() && operation.isCancelled && !hasOutput.get()) {
            "Timestamp decoder did not propagate pre-cancellation."
        }
    }

    private suspend fun workerIsolation(): Unit = coroutineScope {
        val dispatcher = TimestampProbeDispatcher()
        val codec = TimestampRequestCodec(workerDispatcher = dispatcher)
        check(codec.encode(sampleModel()).contentEquals(sampleWire()))
        val encodeCalls = dispatcher.calls
        check(encodeCalls > 0) { "Timestamp encoder ignored the supplied worker." }
        timestampAssertFields(codec.decode(sampleWire()), TimestampProbeFields())
        check(dispatcher.calls > encodeCalls) { "Timestamp decoder ignored the supplied worker." }
        val vectors = TimestampRequestPositiveVectors.all()
        val first = vectors[1]
        val second = vectors[2]
        val firstEncoded = async { codec.encode(timestampModel(first.fields)) }
        val secondEncoded = async { codec.encode(timestampModel(second.fields)) }
        check(firstEncoded.await().contentEquals(first.canonicalHex.hexToByteArray()))
        check(secondEncoded.await().contentEquals(second.canonicalHex.hexToByteArray()))
        val firstDecoded = async { codec.decode(first.wireHex.hexToByteArray()) }
        val secondDecoded = async { codec.decode(second.wireHex.hexToByteArray()) }
        timestampAssertFields(firstDecoded.await(), first.fields)
        timestampAssertFields(secondDecoded.await(), second.fields)
    }

    private suspend fun exactBoundary(): Unit {
        val exact =
            TimestampRequestLimits(
                maxInputBytes = TS_EXACT_BYTES,
                maxOutputBytes = TS_EXACT_BYTES,
            )
        val codec = TimestampRequestCodec(limits = exact)
        check(codec.encode(sampleModel()).contentEquals(sampleWire()))
        timestampAssertFields(codec.decode(sampleWire()), TimestampProbeFields())
        val input =
            timestampExpectFailure("R074", TimestampRequestRejection.INPUT_LIMIT) {
                TimestampRequestCodec(
                        limits =
                            TimestampRequestLimits(
                                maxInputBytes = TS_SHORT_BYTES,
                                maxOutputBytes = TS_EXACT_BYTES,
                            ),
                    )
                    .decode(sampleWire())
            }
        val output =
            timestampExpectFailure("R074", TimestampRequestRejection.OUTPUT_LIMIT) {
                TimestampRequestCodec(
                        limits =
                            TimestampRequestLimits(
                                maxInputBytes = TS_EXACT_BYTES,
                                maxOutputBytes = TS_SHORT_BYTES,
                            ),
                    )
                    .encode(sampleModel())
            }
        check(input.status == TS_PASS && output.status == TS_PASS) {
            "Timestamp exact resource boundary failed."
        }
    }

    private suspend fun safeDiagnostics(): Unit {
        val hostile = TimestampRequestHostileVectors.all().first { it.id == "R038" }
        val wire =
            timestampExpectFailure("R075", TimestampRequestRejection.INVALID_DER) {
                TimestampRequestCodec().decode(hostile.wireHex.hexToByteArray())
            }
        val policy =
            timestampExpectFailure("R075", TimestampRequestRejection.INVALID_POLICY) {
                TimestampRequestCodec()
                    .encode(timestampModel(TimestampProbeFields(policy = "1..2")))
            }
        val digest =
            timestampExpectFailure("R075", TimestampRequestRejection.DIGEST_LENGTH) {
                timestampModel(TimestampRequestTypedVectors.all().first().fields)
            }
        check(listOf(wire, policy, digest).all { it.status == TS_PASS }) {
            "Timestamp rejection leaked diagnostics or lost its structured category."
        }
    }

    private fun sampleModel(): TimestampRequest = timestampModel(TimestampProbeFields())

    private fun sampleWire(): ByteArray = TS_MINIMAL_DER.hexToByteArray()
}

private class TimestampProbeDispatcher(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
    private val onDispatch: (() -> Unit)? = null,
) : CoroutineDispatcher() {
    private val counter: AtomicInteger = AtomicInteger()

    val calls: Int
        get() = counter.get()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        counter.incrementAndGet()
        onDispatch?.invoke()
        delegate.dispatch(context, block)
    }
}
