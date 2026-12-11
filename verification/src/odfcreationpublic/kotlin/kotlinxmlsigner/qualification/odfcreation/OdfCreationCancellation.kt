package kotlinxmlsigner.qualification.odfcreation

import java.io.File
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinxmlsigner.OdfPackageSignatureCreator

internal suspend fun checkCancellation(
    scope: CoroutineScope,
    source: File,
    output: File,
    key: PrivateKey,
    certificate: X509Certificate,
) {
    val original = source.readBytes()
    val sibling = File(output, "unrelated.txt")
    sibling.writeText("Synthetic unrelated sibling.")
    val retained = sibling.readBytes()
    val input =
        CancellationInput(source = source, output = output, key = key, certificate = certificate)
    cancelBeforeWorker(scope, input)
    checkOutput(output, retained)
    System.out.println("PASS ODFCR007 cancel-before-worker")
    cancelAfterCommit(scope, input)
    checkOutput(output, retained)
    check(source.readBytes().contentEquals(original))
    System.out.println("PASS ODFCR008 cancel-after-commit")
}

private data class CancellationInput(
    val source: File,
    val output: File,
    val key: PrivateKey,
    val certificate: X509Certificate,
)

private suspend fun cancelBeforeWorker(scope: CoroutineScope, input: CancellationInput) {
    val caller = QueuedDispatcher()
    val worker = QueuedDispatcher()
    var returned: File? = null
    val call = scope.launch(caller) { returned = create(input, worker) }
    caller.runNext()
    call.cancel()
    worker.runNext()
    caller.runNext()
    call.join()
    check(call.isCancelled && returned == null && caller.isIdle() && worker.isIdle())
}

private suspend fun cancelAfterCommit(scope: CoroutineScope, input: CancellationInput) {
    val caller = QueuedDispatcher()
    val worker = QueuedDispatcher()
    var returned: File? = null
    val call = scope.launch(caller) { returned = create(input, worker) }
    caller.runNext()
    worker.runNext()
    val staged = input.output.listFiles().orEmpty().single { it.isDirectory }
    check(File(staged, "signed.odt").isFile && returned == null)
    call.cancel()
    caller.runNext()
    worker.runNext()
    caller.runNext()
    call.join()
    check(call.isCancelled && returned == null && caller.isIdle() && worker.isIdle())
}

private suspend fun create(input: CancellationInput, worker: CoroutineDispatcher): File =
    OdfPackageSignatureCreator(workerDispatcher = worker)
        .create(
            source = input.source,
            outputDirectory = input.output,
            privateKey = input.key,
            certificate = input.certificate,
        )

private fun checkOutput(output: File, sibling: ByteArray) {
    val entry = output.listFiles().orEmpty().single()
    check(entry.name == "unrelated.txt" && entry.readBytes().contentEquals(sibling))
}

private class QueuedDispatcher : CoroutineDispatcher() {
    private val queue = LinkedBlockingQueue<Runnable>()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        queue.add(block)
    }

    fun runNext() {
        checkNotNull(queue.poll(DISPATCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                "Expected one queued coroutine step."
            }
            .run()
    }

    fun isIdle(): Boolean = queue.isEmpty()
}

private const val DISPATCH_TIMEOUT_SECONDS = 5L
