package kotlinxmlsigner.internal.odf

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import kotlinxmlsigner.internal.odf.OdfPackageRejection as Reason

private const val ZIP_LOCAL_SIGNATURE = 0x04034b50
private const val ZIP_LOCAL_HEADER_BYTES = 30
private const val FLAGS_OFFSET = 6
private const val METHOD_OFFSET = 8
private const val CRC_OFFSET = 14
private const val COMPRESSED_SIZE_OFFSET = 18
private const val SIZE_OFFSET = 22
private const val NAME_SIZE_OFFSET = 26
private const val EXTRA_SIZE_OFFSET = 28
private const val UNSUPPORTED_MIME_FLAGS = 0x09 // ZIP encryption or a trailing data descriptor.
private const val MAX_MIMETYPE_BYTES = 255

private val mediaType =
    Regex("[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}")

internal fun readOdfMimetype(file: File, entry: ZipEntry, content: ByteArray): String {
    if (entry.method != ZipEntry.STORED || content.size !in 1..MAX_MIMETYPE_BYTES) {
        rejectOdf(Reason.INVALID_MIMETYPE)
    }
    if (content.any { it < 0 }) rejectOdf(Reason.INVALID_MIMETYPE)
    val value = content.toString(Charsets.US_ASCII)
    if (!mediaType.matches(value)) rejectOdf(Reason.INVALID_MIMETYPE)

    RandomAccessFile(file, "r").use { stream ->
        val header = ByteArray(ZIP_LOCAL_HEADER_BYTES)
        stream.readFully(header)
        val layout = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        checkLocalMimetypeHeader(layout, entry)
        val name = ByteArray(ODF_MIMETYPE.length)
        stream.readFully(name)
        if (!name.contentEquals(ODF_MIMETYPE.encodeToByteArray())) {
            rejectOdf(Reason.INVALID_MIMETYPE)
        }
        val firstBytes = ByteArray(content.size)
        stream.readFully(firstBytes)
        if (!firstBytes.contentEquals(content)) rejectOdf(Reason.INVALID_MIMETYPE)
    }
    return value
}

private fun checkLocalMimetypeHeader(header: ByteBuffer, entry: ZipEntry) {
    if (
        header.getInt(0) != ZIP_LOCAL_SIGNATURE ||
            header.getShort(METHOD_OFFSET).toInt() != ZipEntry.STORED
    ) {
        rejectOdf(Reason.INVALID_MIMETYPE)
    }
    if (
        header.getShort(NAME_SIZE_OFFSET).toInt() != ODF_MIMETYPE.length ||
            header.getShort(EXTRA_SIZE_OFFSET).toInt() != 0
    ) {
        rejectOdf(Reason.INVALID_MIMETYPE)
    }
    if ((header.getShort(FLAGS_OFFSET).toInt() and UNSUPPORTED_MIME_FLAGS) != 0) {
        rejectOdf(Reason.INVALID_MIMETYPE)
    }
    if (
        header.getInt(CRC_OFFSET).toUInt().toLong() != entry.crc ||
            header.getInt(SIZE_OFFSET).toLong() != entry.size ||
            header.getInt(COMPRESSED_SIZE_OFFSET).toLong() != entry.compressedSize
    ) {
        rejectOdf(Reason.INVALID_MIMETYPE)
    }
}
