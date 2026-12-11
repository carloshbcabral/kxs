package kotlinxmlsigner.internal.opc

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files

/** Wraps a source or scratch failure before the ZIP package can be admitted. */
internal class OpcStreamException(cause: Exception) :
    IllegalArgumentException("OPC stream could not be admitted.", cause)

internal object OpcStreamAdmission {
    private const val COPY_BUFFER_BYTES = 16_384

    /**
     * Stages one input, retaining at most the compressed wire limit on disk.
     *
     * The caller supplies an app-owned, non-shared scratch directory. The staged file is deleted
     * before a result can return. The same ZIP checks apply as with a local file. The caller owns
     * the source within the synchronous callback and closes it before returning.
     */
    fun readWithInput(
        withInput: ((InputStream) -> Unit) -> Unit,
        scratchDirectory: File,
        limits: OpcPackageLimits,
        checkpoint: () -> Unit,
    ): OpcPackageSnapshot {
        checkpoint()
        return try {
            val staging = Files.createTempFile(scratchDirectory.toPath(), ".kxs-opc-", ".zip")
            AutoCloseable { Files.deleteIfExists(staging) }
                .use {
                    checkpoint()
                    withInput { input ->
                        Files.newOutputStream(staging).use { output ->
                            copy(
                                input = input,
                                output = output,
                                wireBytes = limits.wireBytes,
                                checkpoint = checkpoint,
                            )
                        }
                    }
                    OpcPackageReader.read(staging.toFile(), limits, checkpoint)
                }
        } catch (failure: IOException) {
            checkpoint()
            throw OpcStreamException(failure)
        } catch (failure: SecurityException) {
            checkpoint()
            throw OpcStreamException(failure)
        }
    }

    private fun copy(
        input: InputStream,
        output: OutputStream,
        wireBytes: Long,
        checkpoint: () -> Unit,
    ) {
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        var remaining = wireBytes
        while (true) {
            checkpoint()
            // Read one byte beyond the limit, when possible, to distinguish exact EOF.
            val requested = if (remaining >= buffer.size) buffer.size else remaining.toInt() + 1
            val count = input.read(buffer, 0, requested)
            checkpoint()
            when {
                count == -1 -> return
                count !in 1..requested -> throw IOException("Invalid OPC source read count.")
                count > remaining -> throw OpcPackageException(OpcPackageRejection.PACKAGE_LIMIT)
            }
            output.write(buffer, 0, count)
            remaining -= count
        }
    }
}
