package kotlinxmlsigner.internal.odf

import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.OdfPackageSigningException
import kotlinxmlsigner.OdfPackageSigningRejection
import kotlinxmlsigner.internal.odf.OdfSignatureCreation.GeneratedSignature

internal object OdfArchiveOutput {
    const val SPREADSHEET_MEDIA_TYPE = "application/vnd.oasis.opendocument.spreadsheet"

    fun write(
        source: OdfPackageSnapshot,
        signing: GeneratedSignature,
        destination: File,
        limits: OdfPackageLimits,
        checkpoint: () -> Unit,
    ): File {
        val resultName =
            if (source.mediaType == SPREADSHEET_MEDIA_TYPE) "signed.ods" else "signed.odt"
        val directory = Files.createTempDirectory(destination.toPath(), ".kxs-odf-")
        return StagedOdfArchive(directory, resultName).use { staged ->
            writeArchive(
                source = source,
                signature = signing.bytes,
                destination = staged.temporary,
                wireLimit = limits.wireBytes,
                checkpoint = checkpoint,
            )
            val reopened = OdfPackageReader.read(staged.temporary.toFile(), limits, checkpoint)
            val result = OdfPackageSignatureVerifier().verify(reopened, signing.key, checkpoint)
            if (result is OdfPackageSignatureResult.Rejected) rejectOdfSignature(result)
            checkpoint()
            staged.commit()
        }
    }

    fun discard(file: File) {
        discardOwnedArchive(
            file = file.toPath(),
            directory = checkNotNull(file.parentFile).toPath(),
        )
    }

    private fun writeArchive(
        source: OdfPackageSnapshot,
        signature: ByteArray,
        destination: Path,
        wireLimit: Long,
        checkpoint: () -> Unit,
    ) {
        Files.newOutputStream(destination, CREATE_NEW, WRITE).use { output ->
            ZipOutputStream(OdfWireOutput(output, wireLimit)).use { zip ->
                val mime = checkNotNull(source.copyPart(ODF_MIMETYPE))
                writeEntry(
                    zip = zip,
                    entry = mimetypeEntry(mime),
                    value = mime,
                    checkpoint = checkpoint,
                )
                for (name in source.partNames()) {
                    if (name != ODF_MIMETYPE) {
                        val part = checkNotNull(source.copyPart(name))
                        writeEntry(
                            zip = zip,
                            entry = ZipEntry(name),
                            value = part,
                            checkpoint = checkpoint,
                        )
                    }
                }
                writeEntry(
                    zip = zip,
                    entry = ZipEntry(ODF_DOCUMENT_SIGNATURES),
                    value = signature,
                    checkpoint = checkpoint,
                )
            }
        }
    }

    private fun mimetypeEntry(value: ByteArray): ZipEntry {
        val checksum = CRC32()
        checksum.update(value)
        return ZipEntry(ODF_MIMETYPE).apply {
            method = ZipEntry.STORED
            size = value.size.toLong()
            compressedSize = size
            crc = checksum.value
            time = MIMETYPE_DOS_TIME_MILLIS
        }
    }

    private fun writeEntry(
        zip: ZipOutputStream,
        entry: ZipEntry,
        value: ByteArray,
        checkpoint: () -> Unit,
    ) {
        checkpoint()
        zip.putNextEntry(entry)
        var offset = 0
        while (offset < value.size) {
            checkpoint()
            val count = minOf(a = WRITE_CHUNK_BYTES, b = value.size - offset)
            zip.write(value, offset, count)
            offset += count
        }
        zip.closeEntry()
    }
}

private class StagedOdfArchive(private val directory: Path, resultName: String) : AutoCloseable {
    val temporary: Path = directory.resolve("archive.tmp")
    private val result: Path = directory.resolve(resultName)
    private var isCommitted = false

    fun commit(): File {
        Files.move(temporary, result, ATOMIC_MOVE)
        isCommitted = true
        return result.toFile()
    }

    override fun close() {
        if (!isCommitted) {
            discardOwnedArchive(file = temporary, directory = directory)
        }
    }
}

private fun discardOwnedArchive(file: Path, directory: Path) {
    val isFileRemoved = removeOwnedPath(file)
    val isDirectoryRemoved = removeOwnedPath(directory)
    if (!isFileRemoved || !isDirectoryRemoved) {
        throw OdfPackageSigningException(OdfPackageSigningRejection.OUTPUT_IO)
    }
}

// Treat an already absent path as removed and keep native exception details inside this boundary.
private fun removeOwnedPath(path: Path): Boolean =
    try {
        Files.deleteIfExists(path)
        true
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    }

/** Applies the wire bound as bytes arrive, including ZIP headers and directory records. */
private class OdfWireOutput(private val output: OutputStream, maximum: Long) : OutputStream() {
    private var remaining = maximum

    override fun write(value: Int) {
        reserve(1)
        output.write(value)
    }

    override fun write(buffer: ByteArray, offset: Int, length: Int) {
        reserve(length)
        output.write(buffer, offset, length)
    }

    private fun reserve(length: Int) {
        if (length > remaining) rejectOdf(OdfPackageRejection.WIRE_LIMIT)
        remaining -= length
    }
}

private const val WRITE_CHUNK_BYTES = 16_384

// A date inside the ZIP DOS range in every timezone avoids an extended timestamp extra field.
private const val MIMETYPE_DOS_TIME_MILLIS = 946_728_000_000L
