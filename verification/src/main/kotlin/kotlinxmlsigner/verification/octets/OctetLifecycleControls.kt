package kotlinxmlsigner.verification.octets

import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalizer

/**
 * Public-route ownership and coroutine controls plus separately identified decoder unit controls.
 */
internal object OctetLifecycleControls {
    private const val OWNED_XML: String = "<r>é😀</r>"
    private const val OWNED_EMPTY_XML: String = "<r/>"
    private const val COMMENTS_LABEL: String = "/comments="
    private const val CONCURRENT_OPERATIONS: Int = 4

    suspend fun run(): List<OctetObservation> {
        val observations = ArrayList<OctetObservation>()
        for (route in OctetRoute.entries) {
            for (comments in listOf(false, true)) {
                snapshotBeforeDispatch(route, comments)
                observations.add(
                    OctetObservation(
                        id = "OWN/" + route + COMMENTS_LABEL + comments,
                        actualUtf8 = OWNED_XML,
                    ),
                )
                preCancelled(route, comments)
                observations.add(
                    OctetObservation(
                        id = "CANCEL/" + route + COMMENTS_LABEL + comments,
                        actualUtf8 = null,
                    ),
                )
                concurrentOwnership(route, comments)
                observations.add(
                    OctetObservation(
                        id = "CONCURRENT/" + route + COMMENTS_LABEL + comments,
                        actualUtf8 = OWNED_XML,
                    ),
                )
            }
        }
        return observations
    }

    suspend fun mainSafety(mainDispatcher: CoroutineDispatcher): OctetObservation =
        withContext(mainDispatcher) {
            val caller = Thread.currentThread()
            val worker = RecordingWorker(caller)
            val canonicalizer = XmlCanonicalizer(workerDispatcher = worker)
            val actual = canonicalizer.canonicalizeDocument(OWNED_XML.toByteArray())
            check(actual.contentEquals(OWNED_XML.toByteArray())) {
                "Main-safety control returned unexpected bytes."
            }
            check(worker.calls.get() > 0) { "Wire operation did not dispatch worker execution." }
            check(!worker.hasCallerExecution.get()) {
                "Decoder/writer execution remained on the supplied caller thread."
            }
            OctetObservation(id = "ANDROID-MAIN-WORKER", actualUtf8 = actual.decodeToString())
        }

    private suspend fun snapshotBeforeDispatch(route: OctetRoute, comments: Boolean) {
        coroutineScope {
            val dispatcher = QueuedWorker()
            val canonicalizer = XmlCanonicalizer(workerDispatcher = dispatcher)
            val bytes = OWNED_XML.toByteArray()
            val pending =
                async(start = CoroutineStart.UNDISPATCHED) {
                    route.fromBytes(
                        canonicalizer = canonicalizer,
                        xml = bytes,
                        path = emptyList(),
                        comments = comments,
                        prefixes = emptySet(),
                    )
                }
            check(!pending.isCompleted && dispatcher.hasPending) {
                "Expected the worker boundary after synchronous wire ownership."
            }
            bytes.fill('!'.code.toByte())
            dispatcher.drain()
            val result = pending.await()
            check(result.contentEquals(OWNED_XML.toByteArray())) {
                "Caller byte mutation crossed the ownership boundary."
            }
        }
    }

    private suspend fun preCancelled(route: OctetRoute, comments: Boolean) {
        supervisorScope {
            val operation =
                async(start = CoroutineStart.UNDISPATCHED) {
                    coroutineContext.cancel(
                        CancellationException("Injected pre-copy cancellation."),
                    )
                    route.fromBytes(
                        canonicalizer = XmlCanonicalizer(),
                        xml = OWNED_EMPTY_XML.toByteArray(),
                        path = emptyList(),
                        comments = comments,
                        prefixes = emptySet(),
                    )
                }
            val completion = AtomicReference<Throwable?>()
            operation.invokeOnCompletion { failure -> completion.set(failure) }
            operation.join()
            verifyCancelled(operation = operation, failure = completion.get())
        }
    }

    private fun verifyCancelled(operation: Deferred<ByteArray>, failure: Throwable?) {
        if (failure is CancellationException) {
            check(operation.isCancelled) { "Cancelled operation returned a noncancelled job." }
        } else if (failure != null) {
            throw failure
        } else {
            error("Pre-cancelled octet operation returned output.")
        }
    }

    private suspend fun concurrentOwnership(route: OctetRoute, comments: Boolean) {
        coroutineScope {
            val canonicalizer = XmlCanonicalizer()
            val results =
                (1..CONCURRENT_OPERATIONS)
                    .map {
                        async {
                            route.fromBytes(
                                canonicalizer = canonicalizer,
                                xml = OWNED_XML.toByteArray(),
                                path = emptyList(),
                                comments = comments,
                                prefixes = emptySet(),
                            )
                        }
                    }
                    .awaitAll()
            for (bytes in results) {
                check(bytes.contentEquals(OWNED_XML.toByteArray())) {
                    "Concurrent octet operation changed bytes."
                }
            }
            results.first()[0] = 0
            check(results.drop(1).all { it[0] == '<'.code.toByte() }) {
                "Separate octet outputs shared mutable storage."
            }
            val repeated =
                route.fromBytes(
                    canonicalizer = canonicalizer,
                    xml = OWNED_XML.toByteArray(),
                    path = emptyList(),
                    comments = comments,
                    prefixes = emptySet(),
                )
            check(repeated.contentEquals(OWNED_XML.toByteArray())) {
                "Caller output mutation leaked into a later operation."
            }
        }
    }

    private class QueuedWorker : CoroutineDispatcher() {
        private val queue = ConcurrentLinkedQueue<Runnable>()
        val hasPending: Boolean
            get() = queue.isNotEmpty()

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            queue.add(block)
        }

        fun drain() {
            while (true) {
                val block = queue.poll() ?: return
                block.run()
            }
        }
    }

    private class RecordingWorker(
        private val caller: Thread,
        private val delegate: CoroutineDispatcher = Dispatchers.Default,
    ) : CoroutineDispatcher() {
        val calls = AtomicInteger()
        val hasCallerExecution = AtomicBoolean()

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            calls.incrementAndGet()
            delegate.dispatch(context) {
                if (Thread.currentThread() === caller) {
                    hasCallerExecution.set(true)
                }
                block.run()
            }
        }
    }
}
