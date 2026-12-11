package kotlinxmlsigner.privatefixtures.detached

import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinxmlsigner.XmlDetachedSignatureOptions

internal class DetachedCancellationCases(private val fixture: DetachedFixture) {
    private val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun run(): Unit {
        beforeCreation()
        beforeVerification()
        callbackExceptionIdentity()
        suspendedCallback()
        keyExceptionIdentity()
        keyCancelsOperation()
    }

    private suspend fun beforeCreation(): Unit {
        val key = UnavailableDetachedKey()
        cancelled {
            currentCoroutineContext().cancel()
            fixture.creator.createDetached(
                content = original.content,
                privateKey = key,
                publicKey = original.pair.public,
                options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
            )
        }
        check(key.reads.get() == 0)
        fixture.done(number = 181, observation = "PRE_CANCELLED_CREATION_NO_RESULT")
    }

    private suspend fun beforeVerification(): Unit {
        val resolver = ordinaryResolver()
        cancelled {
            currentCoroutineContext().cancel()
            fixture.probe(xml = original.xml, key = original.pair.public, resolver = resolver)
        }
        check(resolver.calls.get() == 0 && resolver.deliveries.get() == 0)
        fixture.done(number = 182, observation = "PRE_CANCELLED_VERIFICATION_NO_RESULT")
    }

    private suspend fun callbackExceptionIdentity(): Unit {
        val expected = CancellationException("Synthetic detached callback cancellation.")
        val resolver =
            DetachedResolver(
                expectedUri = DETACHED_URI,
                expectedMaxBytes = DETACHED_RESOURCE_CAP,
                source = { throw expected },
            )
        val completion = cancelled {
            fixture.probe(xml = original.xml, key = original.pair.public, resolver = resolver)
        }
        check(
            completion === expected && resolver.calls.get() == 1 && resolver.deliveries.get() == 0,
        )
        fixture.resolverEvent(
            number = 183,
            observation = "CALLBACK_SAME_CANCELLATION_NO_RESULT",
            resolver = resolver,
        )
    }

    private suspend fun suspendedCallback(): Unit = coroutineScope {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val returned = AtomicBoolean()
        val resolver =
            DetachedResolver(
                expectedUri = DETACHED_URI,
                expectedMaxBytes = DETACHED_RESOURCE_CAP,
                source = {
                    entered.complete(Unit)
                    release.await()
                    original.content
                },
            )
        val operation = async {
            fixture.probe(xml = original.xml, key = original.pair.public, resolver = resolver)
            returned.set(true)
        }
        entered.await()
        operation.cancel()
        operation.join()
        check(operation.isCancelled && !returned.get())
        check(resolver.calls.get() == 1 && resolver.deliveries.get() == 0)
        fixture.resolverEvent(
            number = 184,
            observation = "SUSPENDED_RESOLVER_CANCELLED_NO_DELIVERY",
            resolver = resolver,
        )
    }

    private suspend fun keyExceptionIdentity(): Unit =
        fixture.main.run {
            val isEntryMain = fixture.main.isMainThread()
            check(isEntryMain)
            val expected = CancellationException("Synthetic detached key-access cancellation.")
            val observedWorker = AtomicBoolean()
            val key =
                observedDetachedRsa(
                    pair = original.pair,
                    observed = {
                        val isWorker = !fixture.main.isMainThread()
                        observedWorker.set(isWorker)
                        check(isWorker)
                        throw expected
                    },
                )
            val completion = cancelled {
                fixture.creator.createDetached(
                    content = original.content,
                    privateKey = key,
                    publicKey = original.pair.public,
                    options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
                )
            }
            val isResumedMain = fixture.main.isMainThread()
            val isPrivateWorker = observedWorker.get()
            val privateReads = key.algorithmReads.get()
            val exportReads = key.exportReads.get()
            val isSameCancellation = completion === expected
            check(
                isResumedMain &&
                    isPrivateWorker &&
                    privateReads == 1 &&
                    exportReads == 0 &&
                    isSameCancellation,
            )
            fixture.done(
                number = 185,
                observation = "PRIVATE_METADATA_SAME_CANCELLATION_NO_XML",
                details =
                    listOf(
                        "ENTRY_MAIN=$isEntryMain",
                        "PRIVATE_METADATA_WORKER=$isPrivateWorker",
                        "RESUMED_MAIN=$isResumedMain",
                        "PRIVATE_READS=$privateReads",
                        "EXPORT_READS=$exportReads",
                        "SAME_CANCELLATION=$isSameCancellation",
                    ),
            )
        }

    private suspend fun keyCancelsOperation(): Unit {
        val selected = AtomicReference<Job?>()
        val key =
            observedDetachedRsa(
                pair = original.pair,
                observed = { checkNotNull(selected.get()).cancel() },
            )
        cancelled {
            selected.set(currentCoroutineContext().job)
            fixture.creator.createDetached(
                content = original.content,
                privateKey = key,
                publicKey = original.pair.public,
                options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
            )
        }
        check(key.algorithmReads.get() > 0 && key.exportReads.get() == 0)
        fixture.done(number = 186, observation = "POST_METADATA_CHECKPOINT_CANCELLED_NO_XML")
    }

    private fun ordinaryResolver(): DetachedResolver =
        DetachedResolver(
            expectedUri = DETACHED_URI,
            expectedMaxBytes = DETACHED_RESOURCE_CAP,
            source = { original.content },
        )

    private suspend fun cancelled(operation: suspend () -> Unit): Throwable? = coroutineScope {
        val returned = AtomicBoolean()
        val completion = AtomicReference<Throwable?>()
        val running = async {
            operation()
            returned.set(true)
        }
        running.invokeOnCompletion { cause -> completion.set(cause) }
        running.join()
        check(running.isCancelled && !returned.get())
        completion.get()
    }
}
