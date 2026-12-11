package kotlinxmlsigner.internal.asic

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

internal enum class AsicKind(val mediaType: String, val baselineExtension: String) {
    SIMPLE("application/vnd.etsi.asic-s+zip", ".asics"),
    EXTENDED("application/vnd.etsi.asic-e+zip", ".asice"),
}

internal enum class AsicPackageRejection {
    WIRE_LIMIT,
    ENTRY_LIMIT,
    PART_LIMIT,
    TOTAL_LIMIT,
    INVALID_ZIP,
    UNSUPPORTED_ZIP_LAYOUT,
    UNSUPPORTED_COMPRESSION,
    INVALID_NAME,
    CONFLICTING_NAMES,
    INCONSISTENT_ENTRY,
    INVALID_MIMETYPE,
    CONFLICTING_MIMETYPE,
    MISSING_SIGNATURE_DOCUMENT,
    INVALID_PAYLOAD_STRUCTURE,
    UNSUPPORTED_METADATA,
    UNSUPPORTED_SIGNATURE_FORMAT,
    INVALID_SIGNATURE_ENVELOPE,
    UNSUPPORTED_SIGNATURE_ENVELOPE,
    BASELINE_LAYOUT_REQUIRED,
    INVALID_REFERENCE,
    MISSING_REFERENCE_TARGET,
}

internal class AsicPackageException(
    val reason: AsicPackageRejection,
    cause: IOException? = null,
) : IllegalArgumentException("ASiC package rejected: ${reason.name}", cause)

internal data class AsicPackageLimits(
    val wireBytes: Long = MAX_ARCHIVE_BYTES,
    val entries: Int = MAX_ENTRY_COUNT,
    val partBytes: Int = MAX_PART_BYTES,
    val totalBytes: Long = MAX_ARCHIVE_BYTES,
) {
    init {
        require(wireBytes > 0 && entries > 0 && partBytes >= 0 && totalBytes >= 0)
    }
}

internal class AsicPackageSnapshot
internal constructor(
    val kind: AsicKind,
    val mediaType: String?,
    private val parts: Map<String, ByteArray>,
    private val payloads: List<String>,
    private val signatures: List<String>,
    private val metadata: List<String>,
) {
    fun payloadNames(): List<String> = payloads.toList()

    fun signatureDocumentNames(): List<String> = signatures.toList()

    fun metadataNames(): List<String> = metadata.toList()

    fun partSize(name: String): Int? = parts[name]?.size

    fun copyPart(name: String): ByteArray? = parts[name]?.copyOf()

    fun resolvePartName(reference: String): String {
        val name = asicReferenceName(reference)
        if (name !in parts) rejectAsic(AsicPackageRejection.MISSING_REFERENCE_TARGET)
        return name
    }
}

internal object AsicPackageReader {
    /** Reads an input file kept stable by its owner for the duration of admission. */
    fun read(
        file: File,
        kind: AsicKind,
        limits: AsicPackageLimits = AsicPackageLimits(),
        checkpoint: () -> Unit = {},
    ): AsicPackageSnapshot {
        checkpoint()
        return try {
            RandomAccessFile(file, "r").use { wire ->
                val expectedEntries = requireSingleVolume(wire, limits)
                ZipFile(file, Charsets.UTF_8).use { zip ->
                    if (zip.size() != expectedEntries) rejectAsic(AsicPackageRejection.INVALID_ZIP)
                    val parts = readParts(zip, limits, checkpoint)
                    admitPackage(wire, kind, parts)
                }
            }
        } catch (failure: IOException) {
            throw AsicPackageException(AsicPackageRejection.INVALID_ZIP, failure)
        }
    }
}

private const val MAX_ARCHIVE_BYTES = 33_554_432L
private const val MAX_ENTRY_COUNT = 4_096
private const val MAX_PART_BYTES = 8_388_608
private const val READ_CHUNK = 16_384
private const val META_ROOT = "META-INF"
private const val MIME_NAME = "mimetype"
private const val SIMPLE_SIGNATURE_NAME = "META-INF/signatures.xml"
private const val ZIP_END_RECORD = 0x06054b50
private const val ZIP_LOCAL_HEADER = 0x04034b50
private const val ZIP_END_BYTES = 22
private const val ZIP_LOCAL_BYTES = 30
private const val END_DISK_OFFSET = 4
private const val END_DIRECTORY_DISK_OFFSET = 6
private const val END_DISK_ENTRY_COUNT_OFFSET = 8
private const val END_ENTRY_COUNT_OFFSET = 10
private const val END_DIRECTORY_SIZE_OFFSET = 12
private const val END_DIRECTORY_START_OFFSET = 16
private const val END_COMMENT_LENGTH_OFFSET = 20
private const val LOCAL_FLAGS_OFFSET = 6
private const val LOCAL_METHOD_OFFSET = 8
private const val LOCAL_COMPRESSED_SIZE_OFFSET = 18
private const val LOCAL_SIZE_OFFSET = 22
private const val LOCAL_NAME_LENGTH_OFFSET = 26
private const val LOCAL_EXTRA_LENGTH_OFFSET = 28
private const val MAX_UINT16 = 0xffff
private const val MAX_UINT32 = 0xffffffffL
private const val ZIP_ENCRYPTED_FLAG = 1

private fun requireSingleVolume(wire: RandomAccessFile, limits: AsicPackageLimits): Int {
    val length = wire.length()
    if (length > limits.wireBytes) rejectAsic(AsicPackageRejection.WIRE_LIMIT)
    val tail = ByteArray(minOf(a = length, b = (ZIP_END_BYTES + MAX_UINT16).toLong()).toInt())
    wire.seek(length - tail.size)
    wire.readFully(tail)
    val end = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
    val offset =
        (tail.size - ZIP_END_BYTES downTo 0).firstOrNull { candidate ->
            end.getInt(candidate) == ZIP_END_RECORD &&
                end.uint16(candidate + END_COMMENT_LENGTH_OFFSET) ==
                    tail.size - candidate - ZIP_END_BYTES
        } ?: rejectAsic(AsicPackageRejection.INVALID_ZIP)
    val entries = end.uint16(offset + END_ENTRY_COUNT_OFFSET)
    val directorySize = end.uint32(offset + END_DIRECTORY_SIZE_OFFSET)
    val directoryOffset = end.uint32(offset + END_DIRECTORY_START_OFFSET)
    val isSplit =
        end.uint16(offset + END_DISK_OFFSET) != 0 ||
            end.uint16(offset + END_DIRECTORY_DISK_OFFSET) != 0 ||
            end.uint16(offset + END_DISK_ENTRY_COUNT_OFFSET) != entries
    val isZip64 =
        entries == MAX_UINT16 || directorySize == MAX_UINT32 || directoryOffset == MAX_UINT32
    val isDirectoryAdjacent = directoryOffset + directorySize == length - tail.size + offset
    if (isSplit || isZip64 || !isDirectoryAdjacent) {
        rejectAsic(AsicPackageRejection.UNSUPPORTED_ZIP_LAYOUT)
    }
    if (entries > limits.entries) rejectAsic(AsicPackageRejection.ENTRY_LIMIT)
    return entries
}

private fun readParts(
    zip: ZipFile,
    limits: AsicPackageLimits,
    checkpoint: () -> Unit,
): Map<String, ByteArray> {
    val names = HashSet<String>()
    val parts = LinkedHashMap<String, ByteArray>()
    var remaining = limits.totalBytes
    for (entry in zip.entries()) {
        checkpoint()
        val name = entry.name.removeSuffix("/")
        requireAsicPath(name, AsicPackageRejection.INVALID_NAME)
        if (!names.add(name)) rejectAsic(AsicPackageRejection.CONFLICTING_NAMES)
        validateEntry(entry, limits.partBytes, remaining)
        val bytes = readEntry(zip, entry, checkpoint)
        remaining -= bytes.size
        if (!entry.isDirectory) parts[name] = bytes
    }
    for (name in names) {
        checkpoint()
        var separator = name.lastIndexOf('/')
        while (separator >= 0) {
            if (name.substring(startIndex = 0, endIndex = separator) in parts) {
                rejectAsic(AsicPackageRejection.CONFLICTING_NAMES)
            }
            separator = name.lastIndexOf('/', separator - 1)
        }
    }
    return parts
}

private fun validateEntry(entry: ZipEntry, partLimit: Int, remaining: Long) {
    if (entry.method != ZipEntry.STORED && entry.method != ZipEntry.DEFLATED) {
        rejectAsic(AsicPackageRejection.UNSUPPORTED_COMPRESSION)
    }
    val hasRequiredFields = entry.size >= 0 && entry.compressedSize >= 0 && entry.crc >= 0
    val isDirectorySizeValid = !entry.isDirectory || entry.size == 0L
    if (!hasRequiredFields || !isDirectorySizeValid) {
        rejectAsic(AsicPackageRejection.INCONSISTENT_ENTRY)
    }
    if (entry.size > partLimit) rejectAsic(AsicPackageRejection.PART_LIMIT)
    if (entry.size > remaining) rejectAsic(AsicPackageRejection.TOTAL_LIMIT)
}

private fun readEntry(zip: ZipFile, entry: ZipEntry, checkpoint: () -> Unit): ByteArray {
    val bytes = ByteArray(entry.size.toInt())
    val crc = CRC32()
    val input = zip.getInputStream(entry) ?: rejectAsic(AsicPackageRejection.INCONSISTENT_ENTRY)
    input.use { stream ->
        var offset = 0
        while (offset < bytes.size) {
            checkpoint()
            val count = stream.read(bytes, offset, minOf(a = READ_CHUNK, b = bytes.size - offset))
            if (count <= 0) rejectAsic(AsicPackageRejection.INCONSISTENT_ENTRY)
            crc.update(bytes, offset, count)
            offset += count
        }
        checkpoint()
        if (stream.read() != -1 || crc.value != entry.crc) {
            rejectAsic(AsicPackageRejection.INCONSISTENT_ENTRY)
        }
    }
    return bytes
}

private fun admitPackage(
    wire: RandomAccessFile,
    kind: AsicKind,
    parts: Map<String, ByteArray>,
): AsicPackageSnapshot {
    val marker = parts[MIME_NAME]?.let { readMimetype(wire, kind, it) }
    if (META_ROOT in parts) rejectAsic(AsicPackageRejection.INVALID_PAYLOAD_STRUCTURE)
    val metadata = parts.keys.filter { it.startsWith("$META_ROOT/") }
    val payloads = parts.keys.filter { it != MIME_NAME && !it.startsWith("$META_ROOT/") }
    val signatureDocuments = metadata.filter { isSignatureDocument(kind, it) }
    val additionalMetadata = metadata - signatureDocuments.toSet()
    if (additionalMetadata.any(::isSeparateSignatureFormat)) {
        rejectAsic(AsicPackageRejection.UNSUPPORTED_SIGNATURE_FORMAT)
    }
    val hasSingleRootPayload = payloads.size == 1 && '/' !in payloads.single()
    if (payloads.isEmpty() || kind == AsicKind.SIMPLE && !hasSingleRootPayload) {
        rejectAsic(AsicPackageRejection.INVALID_PAYLOAD_STRUCTURE)
    }
    if (signatureDocuments.isEmpty()) rejectAsic(AsicPackageRejection.MISSING_SIGNATURE_DOCUMENT)
    if (kind == AsicKind.SIMPLE && additionalMetadata.isNotEmpty()) {
        rejectAsic(AsicPackageRejection.UNSUPPORTED_METADATA)
    }
    return AsicPackageSnapshot(
        kind = kind,
        mediaType = marker,
        parts = parts,
        payloads = payloads,
        signatures = signatureDocuments,
        metadata = additionalMetadata,
    )
}

private fun isSignatureDocument(kind: AsicKind, path: String): Boolean =
    when (kind) {
        AsicKind.SIMPLE -> path == SIMPLE_SIGNATURE_NAME
        AsicKind.EXTENDED ->
            path.substringAfterLast('/').let { it.endsWith(".xml") && "signatures" in it }
    }

private fun isSeparateSignatureFormat(path: String): Boolean =
    path.substringAfterLast('/').lowercase().let { name ->
        name.endsWith(".p7s") ||
            name.endsWith(".tst") ||
            name.endsWith(".ers") ||
            "evidencerecord" in name ||
            "asicarchivemanifest" in name
    }

private val mediaTypeToken = Regex("[A-Za-z0-9!#\$&^_.+-]+/[A-Za-z0-9!#\$&^_.+-]+(?:;[ -~]+)?")

private fun readMimetype(wire: RandomAccessFile, kind: AsicKind, content: ByteArray): String {
    val name = MIME_NAME.encodeToByteArray()
    val header = ByteArray(ZIP_LOCAL_BYTES + name.size)
    wire.seek(0)
    wire.readFully(header)
    val local = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
    val isStored =
        local.uint16(LOCAL_METHOD_OFFSET) == ZipEntry.STORED &&
            local.uint16(LOCAL_FLAGS_OFFSET) and ZIP_ENCRYPTED_FLAG == 0
    val hasName =
        local.uint16(LOCAL_NAME_LENGTH_OFFSET) == name.size &&
            header
                .copyOfRange(fromIndex = ZIP_LOCAL_BYTES, toIndex = header.size)
                .contentEquals(name)
    val hasHeader =
        local.getInt(0) == ZIP_LOCAL_HEADER &&
            hasName &&
            local.uint16(LOCAL_EXTRA_LENGTH_OFFSET) == 0
    val hasMatchingSize =
        local.uint32(LOCAL_COMPRESSED_SIZE_OFFSET) == content.size.toLong() &&
            local.uint32(LOCAL_SIZE_OFFSET) == content.size.toLong()
    if (!hasHeader || !isStored || !hasMatchingSize) {
        rejectAsic(AsicPackageRejection.INVALID_MIMETYPE)
    }
    val firstBytes = ByteArray(content.size)
    wire.readFully(firstBytes)
    val value = content.toString(Charsets.US_ASCII)
    if (!content.contentEquals(firstBytes) || !mediaTypeToken.matches(value)) {
        rejectAsic(AsicPackageRejection.INVALID_MIMETYPE)
    }
    if (AsicKind.entries.any { it != kind && it.mediaType.equals(value, ignoreCase = true) }) {
        rejectAsic(AsicPackageRejection.CONFLICTING_MIMETYPE)
    }
    return value
}

private fun ByteBuffer.uint16(offset: Int): Int = getShort(offset).toInt() and MAX_UINT16

private fun ByteBuffer.uint32(offset: Int): Long = getInt(offset).toLong() and MAX_UINT32

internal fun rejectAsic(reason: AsicPackageRejection): Nothing = throw AsicPackageException(reason)
