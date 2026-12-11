package kotlinxmlsigner.privatefixtures.multireference

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiCancellationCases(private val fixture: MultiFixture) {
    private val options: XmlSameDocumentSignatureOptions
        get() = XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))

    suspend fun privateWorkerIdentity(): Unit =
        fixture.row("F04") {
            fixture.main.run {
                val isEntryMain = fixture.main.isMainThread()
                check(isEntryMain)
                val expected = CancellationException("Synthetic private metadata cancellation.")
                val worker = AtomicBoolean()
                val key = MultiPrivateProbe {
                    val isObserved = fixture.worker.isCurrent() && !fixture.main.isMainThread()
                    worker.set(isObserved)
                    check(isObserved)
                    throw expected
                }
                val completion = multiCancelled {
                    fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key)
                }
                val isResumedMain = fixture.main.isMainThread()
                val isSameCancellation = completion === expected
                check(
                    isResumedMain &&
                        worker.get() &&
                        isSameCancellation &&
                        key.algorithmReads.get() == 1 &&
                        key.exportReads.get() == 0,
                )
                listOf(
                    "ENTRY_MAIN=$isEntryMain",
                    "PRIVATE_METADATA_WORKER=${worker.get()}",
                    "RESUMED_MAIN=$isResumedMain",
                    MULTI_PRIVATE_READS_WITNESS + key.algorithmReads.get(),
                    MULTI_EXPORT_READS_WITNESS + key.exportReads.get(),
                    "SAME_CANCELLATION=$isSameCancellation",
                )
            }
        }

    suspend fun beforeCreation(): Unit =
        fixture.row("F05") {
            val key = MultiPrivateProbe()
            multiCancelled {
                currentCoroutineContext().cancel()
                fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key)
            }
            check(key.algorithmReads.get() == 0 && key.exportReads.get() == 0)
            listOf(
                "CANCELLED=true",
                MULTI_PRIVATE_READS_WITNESS + key.algorithmReads.get(),
                MULTI_EXPORT_READS_WITNESS + key.exportReads.get(),
            )
        }

    suspend fun beforeVerification(): Unit =
        fixture.row("F06") {
            val original = checkNotNull(fixture.originals["A01"])
            multiCancelled {
                currentCoroutineContext().cancel()
                fixture.verify(original.xml, original.pair.public, multiRequirement("A", 0))
            }
            listOf("CANCELLED=true", "PAYLOAD_ISSUED=false")
        }

    suspend fun afterMetadata(): Unit =
        fixture.row("F07") {
            val selected = AtomicReference<Job?>()
            val key = MultiPrivateProbe {
                check(fixture.worker.isCurrent())
                checkNotNull(selected.get()).cancel()
                "RSA"
            }
            multiCancelled {
                selected.set(currentCoroutineContext().job)
                fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key)
            }
            check(key.algorithmReads.get() == 1 && key.exportReads.get() == 0)
            listOf(
                "POST_METADATA_CANCELLED=true",
                MULTI_PRIVATE_READS_WITNESS + key.algorithmReads.get(),
                MULTI_EXPORT_READS_WITNESS + key.exportReads.get(),
            )
        }

    suspend fun nestedIdentity(): Unit =
        fixture.row("F14") {
            val expected = CancellationException("Synthetic nested cancellation.")
            val key = MultiPrivateProbe {
                throw IllegalStateException("Synthetic wrapper.", expected)
            }
            val completion = multiCancelled {
                fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key)
            }
            check(
                completion === expected &&
                    key.algorithmReads.get() == 1 &&
                    key.exportReads.get() == 0,
            )
            listOf(
                "SAME_NESTED_CANCELLATION=${completion === expected}",
                MULTI_PRIVATE_READS_WITNESS + key.algorithmReads.get(),
                MULTI_EXPORT_READS_WITNESS + key.exportReads.get(),
            )
        }
}
