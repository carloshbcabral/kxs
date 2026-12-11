package kotlinxmlsigner.privatefixtures.multisignature

import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext

internal class AppendCancellationCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        privateIdentity()
        beforeEntry()
    }

    private suspend fun privateIdentity(): Unit =
        fixture.row("Q05") {
            fixture.platform.main.run {
                val isEntryMain = fixture.platform.main.isMainThread()
                check(isEntryMain)
                val expected =
                    CancellationException("Synthetic append private metadata cancellation.")
                val isWorkerObserved = AtomicBoolean()
                val key = AppendPrivateProbe {
                    val isWorker =
                        fixture.worker.isCurrent() && !fixture.platform.main.isMainThread()
                    isWorkerObserved.set(isWorker)
                    check(isWorker)
                    throw expected
                }
                val completion = appendCancelled {
                    fixture.append(fixture.request().copy(privateKey = key))
                }
                val isResumedMain = fixture.platform.main.isMainThread()
                val isSameCancellation = completion === expected
                check(isResumedMain && isWorkerObserved.get() && isSameCancellation)
                check(key.algorithmReads.get() == 1 && key.exportReads.get() == 0)
                listOf(
                    "ENTRY_MAIN=$isEntryMain",
                    "PRIVATE_METADATA_WORKER=${isWorkerObserved.get()}",
                    "RESUMED_MAIN=$isResumedMain",
                    "PRIVATE_READS=${key.algorithmReads.get()}",
                    "EXPORT_READS=${key.exportReads.get()}",
                    "SAME_CANCELLATION=$isSameCancellation",
                )
            }
        }

    private suspend fun beforeEntry(): Unit =
        fixture.row("Q06") {
            val probe = AppendPrivateProbe()
            val completion = appendCancelled {
                currentCoroutineContext().cancel()
                fixture.append(fixture.request().copy(privateKey = probe))
            }
            check(completion is CancellationException)
            appendNoPrivate(probe)
            listOf("PRE_CANCELLED=true", "PRIVATE_READS=0", "EXPORT_READS=0", "OUTPUT_ABSENT=true")
        }
}
