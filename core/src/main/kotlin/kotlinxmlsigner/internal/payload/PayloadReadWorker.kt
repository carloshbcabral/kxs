package kotlinxmlsigner.internal.payload

/** Run one synchronous read on the borrowed worker with the active caller's checkpoint. */
internal interface PayloadReadWorker {
    suspend fun <T> execute(operation: (checkpoint: () -> Unit) -> T): T
}
