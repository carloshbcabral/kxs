package kotlinxmlsigner.privatefixtures.detached

import java.security.KeyPair
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

internal class DetachedMainCases(private val fixture: DetachedFixture) {
    private val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun run(): Unit {
        workerFromMain()
        cancellationFromMain()
    }

    private suspend fun workerFromMain(): Unit =
        fixture.main.run {
            val isEntryMain = fixture.main.isMainThread()
            check(isEntryMain)
            val key =
                observedDetachedRsaPublic(
                    pair = original.pair,
                    observed = { check(!fixture.main.isMainThread()) },
                )
            val pair = KeyPair(key, original.pair.private)
            val created = fixture.create(pair = pair, content = original.content)
            check(
                fixture.main.isMainThread() && key.modulusReads.get() > 0,
            )
            val resolver =
                DetachedResolver(
                    expectedUri = DETACHED_URI,
                    expectedMaxBytes = DETACHED_RESOURCE_CAP,
                    source = {
                        check(!fixture.main.isMainThread())
                        original.content
                    },
                )
            val probe = fixture.probe(xml = created.xml, key = pair.public, resolver = resolver)
            detachedValid(probe = probe, content = original.content)
            val isResumedMain = fixture.main.isMainThread()
            check(isResumedMain)
            fixture.done(
                number = 190,
                observation = "MAIN_ENTRY_WORKER_OPERATION_MAIN_RESUMPTION",
                operations = 2,
                probes = listOf(probe),
                details =
                    listOf(
                        fixture.main.scope,
                        "ENTRY_MAIN=$isEntryMain",
                        "RESUMED_MAIN=$isResumedMain",
                        "PUBLIC_READS=${key.modulusReads.get()}",
                    ),
            )
        }

    private suspend fun cancellationFromMain(): Unit =
        fixture.main.run {
            coroutineScope {
                check(fixture.main.isMainThread())
                val entered = CompletableDeferred<Unit>()
                val release = CompletableDeferred<Unit>()
                val returned = AtomicBoolean()
                val heartbeat = AtomicInteger()
                val resolver =
                    DetachedResolver(
                        expectedUri = DETACHED_URI,
                        expectedMaxBytes = DETACHED_RESOURCE_CAP,
                        source = {
                            check(!fixture.main.isMainThread())
                            entered.complete(Unit)
                            release.await()
                            original.content
                        },
                    )
                val operation = async {
                    check(fixture.main.isMainThread())
                    fixture.probe(
                        xml = original.xml,
                        key = original.pair.public,
                        resolver = resolver,
                    )
                    returned.set(true)
                }
                entered.await()
                check(fixture.main.isMainThread())
                heartbeat.incrementAndGet()
                operation.cancel()
                operation.join()
                check(operation.isCancelled && !returned.get() && heartbeat.get() == 1)
                check(resolver.calls.get() == 1 && resolver.deliveries.get() == 0)
                check(fixture.main.isMainThread())
                fixture.resolverEvent(
                    number = 191,
                    observation = "MAIN_SUSPENDED_RESOLVER_CANCELLED_NO_RESULT",
                    resolver = resolver,
                    details =
                        listOf(
                            fixture.main.scope,
                            "CANCELLED=${operation.isCancelled}",
                            "HEARTBEAT=${heartbeat.get()}",
                        ),
                )
            }
        }
}
