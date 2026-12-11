package kotlinxmlsigner.internal.odf

import java.io.File
import java.io.IOException
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import kotlinxmlsigner.internal.odf.OdfPackageRejection as Reason

/** Admits a caller-owned, stable ZIP file without extracting paths to the filesystem. */
internal object OdfPackageReader {
    fun read(
        file: File,
        limits: OdfPackageLimits = OdfPackageLimits(),
        checkpoint: () -> Unit = {},
    ): OdfPackageSnapshot {
        checkpoint()
        if (file.length() > limits.wireBytes) rejectOdf(Reason.WIRE_LIMIT)
        return try {
            ZipFile(file, Charsets.UTF_8).use { zip ->
                admit(zip = zip, source = file, limits = limits, checkpoint = checkpoint)
            }
        } catch (failure: IOException) {
            throw OdfPackageException(Reason.INVALID_ARCHIVE, failure)
        }
    }

    private fun admit(
        zip: ZipFile,
        source: File,
        limits: OdfPackageLimits,
        checkpoint: () -> Unit,
    ): OdfPackageSnapshot {
        if (zip.size() > limits.entries) rejectOdf(Reason.ENTRY_LIMIT)
        val files = inventory(zip, limits, checkpoint)
        if (ODF_MANIFEST !in files) rejectOdf(Reason.MISSING_MANIFEST)
        val manifest = readEntry(zip, files.getValue(ODF_MANIFEST), checkpoint)
        val mimeEntry = files[ODF_MIMETYPE]
        val mimeBytes = mimeEntry?.let { readEntry(zip, it, checkpoint) }
        val mime = mimeBytes?.let { readOdfMimetype(source, mimeEntry, it) }
        verifyOdfManifest(
            bytes = manifest,
            files = files.keys,
            mimetype = mime,
            checkpoint = checkpoint,
        )
        val signatures = files[ODF_DOCUMENT_SIGNATURES]?.let { readEntry(zip, it, checkpoint) }
        if (signatures != null) checkOdfSignatureRoot(signatures, checkpoint)
        val parts = buildMap {
            for ((name, entry) in files) {
                checkpoint()
                val content =
                    when (name) {
                        ODF_MANIFEST -> manifest
                        ODF_MIMETYPE -> checkNotNull(mimeBytes)
                        ODF_DOCUMENT_SIGNATURES -> checkNotNull(signatures)
                        else -> readEntry(zip, entry, checkpoint)
                    }
                put(name, content)
            }
        }
        checkpoint()
        return OdfPackageSnapshot(mime, parts)
    }

    private fun inventory(
        zip: ZipFile,
        limits: OdfPackageLimits,
        checkpoint: () -> Unit,
    ): Map<String, ZipEntry> {
        val entries = LinkedHashMap<String, ZipEntry>()
        var remaining = limits.totalBytes
        for (entry in zip.entries()) {
            checkpoint()
            val name = entry.name.removeSuffix("/")
            checkOdfName(name)
            if (entries.putIfAbsent(name, entry) != null) rejectOdf(Reason.CONFLICTING_PART_NAMES)
            checkEntry(entry, limits, remaining)
            remaining -= entry.size
        }
        for (name in entries.keys) {
            checkpoint()
            var slash = name.lastIndexOf('/')
            while (slash > 0) {
                if (
                    entries[name.substring(startIndex = 0, endIndex = slash)]?.isDirectory == false
                ) {
                    rejectOdf(Reason.CONFLICTING_PART_NAMES)
                }
                slash = name.lastIndexOf('/', slash - 1)
            }
        }
        return entries.filterValues { !it.isDirectory }
    }

    private fun checkEntry(entry: ZipEntry, limits: OdfPackageLimits, remaining: Long) {
        if (entry.method != ZipEntry.STORED && entry.method != ZipEntry.DEFLATED) {
            rejectOdf(Reason.UNSUPPORTED_COMPRESSION)
        }
        if (entry.size < 0 || entry.compressedSize < 0 || entry.crc < 0) {
            rejectOdf(Reason.INVALID_ARCHIVE)
        }
        if (entry.isDirectory && (entry.size != 0L || entry.crc != 0L)) {
            rejectOdf(Reason.INCONSISTENT_PART_DATA)
        }
        if (entry.size > limits.partBytes) rejectOdf(Reason.PART_LIMIT)
        if (entry.size > remaining) rejectOdf(Reason.TOTAL_LIMIT)
    }
}

private const val MAX_NAME_CHARACTERS = 1_024
private const val READ_CHUNK_BYTES = 16_384

internal fun checkOdfName(name: String) {
    if (name.isEmpty() || name.length > MAX_NAME_CHARACTERS) rejectOdf(Reason.UNSUPPORTED_PART_NAME)
    for (segment in name.split('/')) {
        if (segment.isEmpty() || segment == "." || segment == "..") {
            rejectOdf(Reason.UNSUPPORTED_PART_NAME)
        }
        if (!segment.all(::odfNameCharacter)) {
            rejectOdf(Reason.UNSUPPORTED_PART_NAME)
        }
    }
}

private fun odfNameCharacter(value: Char): Boolean =
    value in 'a'..'z' || value in 'A'..'Z' || value in '0'..'9' || value in "-._~"

private fun readEntry(zip: ZipFile, entry: ZipEntry, checkpoint: () -> Unit): ByteArray {
    val result = ByteArray(entry.size.toInt())
    val checksum = CRC32()
    val input = zip.getInputStream(entry) ?: rejectOdf(Reason.INCONSISTENT_PART_DATA)
    input.use { stream ->
        var offset = 0
        while (offset < result.size) {
            checkpoint()
            val count =
                stream.read(result, offset, minOf(a = READ_CHUNK_BYTES, b = result.size - offset))
            if (count <= 0) rejectOdf(Reason.INCONSISTENT_PART_DATA)
            checksum.update(result, offset, count)
            offset += count
        }
        checkpoint()
        if (stream.read() != -1 || checksum.value != entry.crc) {
            rejectOdf(Reason.INCONSISTENT_PART_DATA)
        }
    }
    return result
}
